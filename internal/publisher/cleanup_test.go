package publisher

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"math"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"goveto-edge/internal/edgeprotocol"
	"goveto-edge/internal/storage/gen/client"
	"goveto-edge/internal/storage/gen/model"
)

type cleanupRecordedOp struct {
	query string
	args  []driver.NamedValue
}

type cleanupStubState struct {
	mu           sync.Mutex
	ops          []cleanupRecordedOp
	maxVersion   string
	clusterNodes []string
	site         *model.Site
	configVer    *model.ConfigVersion
	nodeUpdates  int
	siteUpdates  int
}

type cleanupStubConnector struct{ state *cleanupStubState }

func (c cleanupStubConnector) Connect(context.Context) (driver.Conn, error) {
	return &cleanupStubConn{state: c.state}, nil
}

func (c cleanupStubConnector) Driver() driver.Driver { return cleanupStubDriver{state: c.state} }

type cleanupStubDriver struct{ state *cleanupStubState }

func (d cleanupStubDriver) Open(string) (driver.Conn, error) {
	return &cleanupStubConn{state: d.state}, nil
}

type cleanupStubConn struct{ state *cleanupStubState }

func (*cleanupStubConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("prepared statements unsupported")
}

func (*cleanupStubConn) Close() error { return nil }

func (*cleanupStubConn) Begin() (driver.Tx, error) { return cleanupStubTx{}, nil }

func (*cleanupStubConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	return cleanupStubTx{}, nil
}

type cleanupStubTx struct{}

func (cleanupStubTx) Commit() error   { return nil }
func (cleanupStubTx) Rollback() error { return nil }

func (c *cleanupStubConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	copied := append([]driver.NamedValue(nil), args...)
	c.state.ops = append(c.state.ops, cleanupRecordedOp{query: query, args: copied})
	if strings.Contains(query, "INSERT INTO node_site_config_versions") {
		c.state.nodeUpdates++
	}
	if strings.Contains(query, `UPDATE "sites"`) {
		c.state.siteUpdates++
	}
	return driver.RowsAffected(1), nil
}

func (c *cleanupStubConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	copied := append([]driver.NamedValue(nil), args...)
	c.state.ops = append(c.state.ops, cleanupRecordedOp{query: query, args: copied})

	switch {
	case strings.Contains(query, "AS max_version"):
		return &cleanupStubRows{
			columns: []string{"max_version"},
			data:    [][]driver.Value{{c.state.maxVersion}},
		}, nil
	case strings.Contains(query, "RETURNING node_id::text AS node_id"):
		rows := make([][]driver.Value, len(c.state.clusterNodes))
		for i, nodeID := range c.state.clusterNodes {
			rows[i] = []driver.Value{nodeID}
		}
		return &cleanupStubRows{columns: []string{"node_id"}, data: rows}, nil
	case strings.Contains(query, `FROM "sites"`):
		if c.state.site == nil {
			return &cleanupStubRows{columns: siteColumns}, nil
		}
		s := c.state.site
		var policyID driver.Value
		if s.PolicyId != nil {
			policyID = *s.PolicyId
		}
		return &cleanupStubRows{
			columns: siteColumns,
			data: [][]driver.Value{{
				s.Id, s.ClusterId, s.CreatorId, s.Name, string(s.Status),
				s.OriginPoolId, policyID, s.Version, s.CreatedAt, s.UpdatedAt,
			}},
		}, nil
	case strings.Contains(query, `FROM "config_versions"`):
		if c.state.configVer == nil {
			return &cleanupStubRows{columns: configVersionColumns}, nil
		}
		v := c.state.configVer
		return &cleanupStubRows{
			columns: configVersionColumns,
			data: [][]driver.Value{{
				v.Id, v.SiteId, v.Version, []byte(v.ConfigJson), v.Hash, string(v.Status), v.CreatedAt,
			}},
		}, nil
	default:
		return &cleanupStubRows{}, nil
	}
}

var (
	siteColumns          = []string{"id", "cluster_id", "creator_id", "name", "status", "origin_pool_id", "policy_id", "version", "created_at", "updated_at"}
	configVersionColumns = []string{"id", "site_id", "version", "config_json", "hash", "status", "created_at"}
)

type cleanupStubRows struct {
	columns []string
	data    [][]driver.Value
	index   int
}

func (r *cleanupStubRows) Columns() []string { return r.columns }
func (r *cleanupStubRows) Close() error      { return nil }
func (r *cleanupStubRows) Next(dest []driver.Value) error {
	if r.index >= len(r.data) {
		return io.EOF
	}
	copy(dest, r.data[r.index])
	r.index++
	return nil
}

type recordingWakerDispatcher struct {
	mu         sync.Mutex
	wokenNodes []string
	dispatchFn func(context.Context, string, string, any, any) error
}

func (d *recordingWakerDispatcher) Dispatch(ctx context.Context, nodeID, kind string, payload, result any) error {
	if d.dispatchFn != nil {
		return d.dispatchFn(ctx, nodeID, kind, payload, result)
	}
	return nil
}

func (d *recordingWakerDispatcher) WakeNodes(_ context.Context, nodeIDs []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.wokenNodes = append(d.wokenNodes, nodeIDs...)
}

func TestRemoveSiteFromClusterTxCancelsPublishesEnqueuesTombstonesAndWakesNodes(t *testing.T) {
	state := &cleanupStubState{
		maxVersion:   "9",
		clusterNodes: []string{"node-a1", "node-a2"},
	}
	sqlDB := sql.OpenDB(cleanupStubConnector{state: state})
	t.Cleanup(func() { _ = sqlDB.Close() })
	db := client.New(sqlDB)
	gw := &recordingWakerDispatcher{}
	svc := sealedSnapshotService(t)
	svc.db = db
	svc.gateway = gw

	removal, err := svc.RemoveSiteFromClusterTx(context.Background(), db, "cluster-a", "site-1", 4)
	if err != nil {
		t.Fatal(err)
	}
	if removal.Version != 10 {
		t.Fatalf("tombstone version = %d, want 10", removal.Version)
	}
	if len(removal.NodeIDs) != 2 || removal.NodeIDs[0] != "node-a1" || removal.NodeIDs[1] != "node-a2" {
		t.Fatalf("removal node IDs = %v, want [node-a1 node-a2]", removal.NodeIDs)
	}

	var sawLock, sawMaxVersion, sawCancelJobs, sawFailDrafts, sawCancelTasks, sawInsertTombstones bool
	for _, op := range state.ops {
		switch {
		case strings.Contains(op.query, "pg_advisory_xact_lock"):
			sawLock = true
		case strings.Contains(op.query, "AS max_version"):
			sawMaxVersion = true
		case strings.Contains(op.query, "UPDATE publish_jobs SET status='CANCELLED'"):
			sawCancelJobs = true
		case strings.Contains(op.query, "UPDATE config_versions SET status='FAILED'"):
			sawFailDrafts = true
		case strings.Contains(op.query, "UPDATE agent_tasks SET status='CANCELLED'"):
			sawCancelTasks = true
		case strings.Contains(op.query, "INSERT INTO agent_tasks"):
			sawInsertTombstones = true
			if op.args[0].Value != "cluster-a" || op.args[4].Value != "10" {
				t.Fatalf("unexpected tombstone insert args: %#v", op.args)
			}
			var cfg edgeprotocol.SiteConfig
			if err := json.Unmarshal(op.args[2].Value.([]byte), &cfg); err != nil {
				t.Fatal(err)
			}
			if !cfg.Disabled || cfg.SiteID != "site-1" || cfg.Version != 10 {
				t.Fatalf("tombstone config = %+v", cfg)
			}
		}
	}
	if !sawLock || !sawMaxVersion || !sawCancelJobs || !sawFailDrafts || !sawCancelTasks || !sawInsertTombstones {
		t.Fatalf("missing expected SQL step: lock=%t max=%t cancelJobs=%t failDrafts=%t cancelTasks=%t tombstones=%t",
			sawLock, sawMaxVersion, sawCancelJobs, sawFailDrafts, sawCancelTasks, sawInsertTombstones)
	}

	// Nodes are woken only after commit via NotifyClusterRemoval.
	if len(gw.wokenNodes) != 0 {
		t.Fatalf("woke nodes before commit: %v", gw.wokenNodes)
	}
	svc.NotifyClusterRemoval(context.Background(), removal)
	if len(gw.wokenNodes) != 2 || gw.wokenNodes[0] != "node-a1" || gw.wokenNodes[1] != "node-a2" {
		t.Fatalf("woken nodes = %v, want [node-a1 node-a2]", gw.wokenNodes)
	}

	// Nil receiver and nil gateway must be safe no-ops.
	var nilSvc *Service
	nilSvc.NotifyClusterRemoval(context.Background(), removal)
	(&Service{}).NotifyClusterRemoval(context.Background(), removal)
}

func TestRemoveSiteFromClusterTxRejectsOverflowVersion(t *testing.T) {
	state := &cleanupStubState{maxVersion: strconv.FormatInt(math.MaxInt64, 10)}
	sqlDB := sql.OpenDB(cleanupStubConnector{state: state})
	t.Cleanup(func() { _ = sqlDB.Close() })
	db := client.New(sqlDB)
	svc := sealedSnapshotService(t)
	svc.db = db

	if _, err := svc.RemoveSiteFromClusterTx(context.Background(), db, "cluster-a", "site-1", 1); err == nil {
		t.Fatal("expected overflow error when max version reached math.MaxInt64")
	}
}

func TestExecuteLockedSkipsSupersededVersionBeforeFanout(t *testing.T) {
	now := time.Now().UTC()
	state := &cleanupStubState{
		site: &model.Site{
			Id: "site-1", ClusterId: "cluster-b", Version: 6,
			Status: model.SiteStatusACTIVE, CreatedAt: now, UpdatedAt: now,
		},
	}
	sqlDB := sql.OpenDB(cleanupStubConnector{state: state})
	t.Cleanup(func() { _ = sqlDB.Close() })
	svc := sealedSnapshotService(t)
	svc.db = client.New(sqlDB)
	svc.concurrency = 2
	dispatched := 0
	svc.gateway = testDispatcher(func(context.Context, string, string, any, any) error {
		dispatched++
		return nil
	})

	targets, _ := json.Marshal([]target{{NodeID: "node-a1"}})
	outcome := svc.executeLocked(context.Background(), &model.PublishJob{
		Id: "job-1", SiteId: "site-1", Version: 5, Targets: targets,
	})
	if outcome.Err == nil || outcome.Retryable {
		t.Fatalf("superseded job outcome = %+v, want terminal failure", outcome)
	}
	if dispatched != 0 {
		t.Fatalf("superseded job dispatched %d tasks, want 0", dispatched)
	}
}

func TestExecuteLockedAbortsFinalizeWhenSiteTransferredDuringFanout(t *testing.T) {
	now := time.Now().UTC()
	cfgJSON, _ := json.Marshal(edgeprotocol.SiteConfig{
		SiteID: "site-1", Version: 5, Domains: []string{"example.test"},
	})
	state := &cleanupStubState{
		site: &model.Site{
			Id: "site-1", ClusterId: "cluster-a", Version: 4,
			Status: model.SiteStatusACTIVE, CreatedAt: now, UpdatedAt: now,
		},
		configVer: &model.ConfigVersion{
			Id: "cv-5", SiteId: "site-1", Version: 5,
			ConfigJson: cfgJSON, Status: model.ConfigStatusDRAFT, CreatedAt: now,
		},
	}
	sqlDB := sql.OpenDB(cleanupStubConnector{state: state})
	t.Cleanup(func() { _ = sqlDB.Close() })
	svc := sealedSnapshotService(t)
	svc.db = client.New(sqlDB)
	svc.concurrency = 2
	svc.gateway = testDispatcher(func(context.Context, string, string, any, any) error {
		// Simulate cross-cluster transfer completing while fanout is in flight.
		state.mu.Lock()
		state.site.ClusterId = "cluster-b"
		state.site.Version = 6
		state.mu.Unlock()
		return nil
	})

	targets, _ := json.Marshal([]target{{NodeID: "node-a1"}})
	outcome := svc.executeLocked(context.Background(), &model.PublishJob{
		Id: "job-1", SiteId: "site-1", Version: 5, Targets: targets,
	})
	if !errors.Is(outcome.Err, errSiteRemovedFromCluster) || outcome.Retryable {
		t.Fatalf("outcome = %+v, want non-retryable errSiteRemovedFromCluster", outcome)
	}
	if state.siteUpdates != 0 || state.nodeUpdates != 0 {
		t.Fatalf("stale publish mutated DB after transfer: siteUpdates=%d nodeUpdates=%d",
			state.siteUpdates, state.nodeUpdates)
	}
}

func TestExecuteLockedSkipsRollbackWhenSiteTransferredDuringPartialFanout(t *testing.T) {
	now := time.Now().UTC()
	cfgJSON, _ := json.Marshal(edgeprotocol.SiteConfig{
		SiteID: "site-1", Version: 5, Domains: []string{"example.test"},
	})
	state := &cleanupStubState{
		site: &model.Site{
			Id: "site-1", ClusterId: "cluster-a", Version: 4,
			Status: model.SiteStatusACTIVE, CreatedAt: now, UpdatedAt: now,
		},
		configVer: &model.ConfigVersion{
			Id: "cv-5", SiteId: "site-1", Version: 5,
			ConfigJson: cfgJSON, Status: model.ConfigStatusDRAFT, CreatedAt: now,
		},
	}
	sqlDB := sql.OpenDB(cleanupStubConnector{state: state})
	t.Cleanup(func() { _ = sqlDB.Close() })
	svc := sealedSnapshotService(t)
	svc.db = client.New(sqlDB)
	svc.concurrency = 2
	var dispatchedVersions []uint64
	var mu sync.Mutex
	svc.gateway = testDispatcher(func(_ context.Context, nodeID, _ string, payload, _ any) error {
		cfg := payload.(edgeprotocol.SiteConfig)
		mu.Lock()
		dispatchedVersions = append(dispatchedVersions, cfg.Version)
		mu.Unlock()
		if nodeID == "node-a2" {
			// Node already received migration tombstone v6 and rejected v5.
			state.mu.Lock()
			state.site.ClusterId = "cluster-b"
			state.site.Version = 6
			state.mu.Unlock()
			return errors.New("site config version is not newer")
		}
		return nil
	})

	targets, _ := json.Marshal([]target{{NodeID: "node-a1"}, {NodeID: "node-a2"}})
	outcome := svc.executeLocked(context.Background(), &model.PublishJob{
		Id: "job-1", SiteId: "site-1", Version: 5, Targets: targets,
	})
	if !errors.Is(outcome.Err, errSiteRemovedFromCluster) || outcome.Retryable {
		t.Fatalf("outcome = %+v, want non-retryable errSiteRemovedFromCluster", outcome)
	}
	if len(dispatchedVersions) != 2 {
		t.Fatalf("expected no rollback dispatch after transfer, got versions %v", dispatchedVersions)
	}
}
