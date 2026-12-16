package sites

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/labstack/echo/v5"

	"goveto-edge/internal/configseal"
	"goveto-edge/internal/edgecontrol"
	"goveto-edge/internal/edgeprotocol"
	"goveto-edge/internal/node"
	"goveto-edge/internal/publisher"
	"goveto-edge/internal/storage/gen/client"
	"goveto-edge/internal/storage/gen/model"
)

type siteCleanupTombstone struct {
	clusterID string
	siteID    string
	version   string
	config    edgeprotocol.SiteConfig
	inTx      bool
}

type siteCleanupPublishJob struct {
	siteID  string
	version int64
	targets []struct {
		NodeID string `json:"node_id"`
	}
}

type siteCleanupWakeEvent struct {
	NodeID      string `json:"node_id"`
	Kind        string `json:"kind"`
	AfterCommit bool   `json:"-"`
}

type siteCleanupDB struct {
	mu                     sync.Mutex
	site                   *model.Site
	pool                   *model.OriginPool
	domains                []model.SiteDomain
	backends               []model.OriginBackend
	nodesByCluster         map[string][]model.Node
	maxVersion             string
	failOriginPoolUpdate   bool
	txCommits              int
	txRollbacks            int
	locksAcquired          []string
	cancelledPublishJobs   int
	failedDraftVersions    int
	cancelledAgentTasks    []string
	enqueuedTombstones     []siteCleanupTombstone
	deletedNodeVersions    int
	deletedSites           int
	createdPublishJobs     []siteCleanupPublishJob
	createdConfigVersions  []edgeprotocol.SiteConfig
	wakeEvents             []siteCleanupWakeEvent
	tombstonesBeforeDelete bool
}

type siteCleanupConnector struct{ db *siteCleanupDB }

func (c siteCleanupConnector) Connect(context.Context) (driver.Conn, error) {
	return &siteCleanupConn{db: c.db}, nil
}

func (c siteCleanupConnector) Driver() driver.Driver { return siteCleanupDriver{db: c.db} }

type siteCleanupDriver struct{ db *siteCleanupDB }

func (d siteCleanupDriver) Open(string) (driver.Conn, error) {
	return &siteCleanupConn{db: d.db}, nil
}

type siteCleanupConn struct {
	db   *siteCleanupDB
	inTx bool
}

type siteCleanupTx struct{ conn *siteCleanupConn }

func (*siteCleanupConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("prepared statements unsupported")
}

func (*siteCleanupConn) Close() error { return nil }

func (c *siteCleanupConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}

func (c *siteCleanupConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	c.inTx = true
	return &siteCleanupTx{conn: c}, nil
}

func (tx *siteCleanupTx) Commit() error {
	tx.conn.db.mu.Lock()
	tx.conn.db.txCommits++
	tx.conn.db.mu.Unlock()
	tx.conn.inTx = false
	return nil
}

func (tx *siteCleanupTx) Rollback() error {
	tx.conn.db.mu.Lock()
	tx.conn.db.txRollbacks++
	tx.conn.db.mu.Unlock()
	tx.conn.inTx = false
	return nil
}

func (c *siteCleanupConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.db.mu.Lock()
	defer c.db.mu.Unlock()

	switch {
	case strings.Contains(query, "pg_advisory_xact_lock"):
		if len(args) > 0 {
			if key, ok := args[0].Value.(string); ok {
				c.db.locksAcquired = append(c.db.locksAcquired, key)
			}
		}
	case strings.Contains(query, "pg_notify"):
		if len(args) >= 2 {
			if raw, ok := args[1].Value.(string); ok {
				var evt siteCleanupWakeEvent
				if json.Unmarshal([]byte(raw), &evt) == nil && evt.Kind == "wake" {
					evt.AfterCommit = !c.inTx && c.db.txCommits > 0
					c.db.wakeEvents = append(c.db.wakeEvents, evt)
				}
			}
		}
	case strings.Contains(query, "UPDATE publish_jobs SET status='CANCELLED'"):
		c.db.cancelledPublishJobs++
	case strings.Contains(query, "UPDATE config_versions SET status='FAILED'"):
		c.db.failedDraftVersions++
	case strings.Contains(query, "UPDATE agent_tasks SET status='CANCELLED'"):
		if len(args) >= 3 {
			if clusterID, ok := args[2].Value.(string); ok {
				c.db.cancelledAgentTasks = append(c.db.cancelledAgentTasks, clusterID)
			}
		}
	case strings.Contains(query, `DELETE FROM "node_site_config_versions"`):
		c.db.deletedNodeVersions++
	case strings.Contains(query, `DELETE FROM "sites"`):
		if len(c.db.enqueuedTombstones) > 0 {
			c.db.tombstonesBeforeDelete = true
		}
		c.db.deletedSites++
		c.db.site = nil
	case strings.Contains(query, `UPDATE "origin_pools"`):
		if c.db.failOriginPoolUpdate {
			return nil, errors.New("injected origin pool failure")
		}
	}
	return driver.RowsAffected(1), nil
}

func (c *siteCleanupConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.db.mu.Lock()
	defer c.db.mu.Unlock()

	now := time.Now().UTC()
	switch {
	case strings.Contains(query, "AS max_version"):
		return &siteCleanupRows{
			columns: []string{"max_version"},
			data:    [][]driver.Value{{c.db.maxVersion}},
		}, nil

	case strings.Contains(query, "INSERT INTO agent_tasks") && strings.Contains(query, "RETURNING node_id::text AS node_id"):
		clusterID, _ := args[0].Value.(string)
		rawPayload, _ := args[2].Value.([]byte)
		siteID, _ := args[3].Value.(string)
		version, _ := args[4].Value.(string)
		var cfg edgeprotocol.SiteConfig
		_ = json.Unmarshal(rawPayload, &cfg)
		c.db.enqueuedTombstones = append(c.db.enqueuedTombstones, siteCleanupTombstone{
			clusterID: clusterID,
			siteID:    siteID,
			version:   version,
			config:    cfg,
			inTx:      c.inTx,
		})
		nodes := c.db.nodesByCluster[clusterID]
		rows := make([][]driver.Value, 0, len(nodes))
		for _, n := range nodes {
			if n.Status != model.NodeStatusDISABLED {
				rows = append(rows, []driver.Value{n.Id})
			}
		}
		return &siteCleanupRows{columns: []string{"node_id"}, data: rows}, nil

	case strings.Contains(query, `UPDATE "sites"`):
		if c.db.site == nil {
			return &siteCleanupRows{columns: mockSiteCols}, nil
		}
		// Apply name / cluster_id / version updates from SET clauses.
		setClause := query
		if idx := strings.Index(setClause, " WHERE "); idx > 0 {
			setClause = setClause[:idx]
		}
		assigns := strings.Split(strings.TrimPrefix(setClause, `UPDATE "sites" SET `), ",")
		for i, assign := range assigns {
			if i >= len(args) {
				break
			}
			switch {
			case strings.Contains(assign, `"name"`):
				if v, ok := args[i].Value.(string); ok {
					c.db.site.Name = v
				}
			case strings.Contains(assign, `"cluster_id"`):
				if v, ok := args[i].Value.(string); ok {
					c.db.site.ClusterId = v
				}
			case strings.Contains(assign, `"version"`):
				if v, ok := args[i].Value.(int64); ok {
					c.db.site.Version = v
				}
			}
		}
		return siteRow(c.db.site), nil

	case strings.Contains(query, `UPDATE "origin_pools"`):
		if c.db.failOriginPoolUpdate {
			return nil, errors.New("injected origin pool failure")
		}
		if c.db.pool != nil {
			setClause := query
			if idx := strings.Index(setClause, " WHERE "); idx > 0 {
				setClause = setClause[:idx]
			}
			assigns := strings.Split(strings.TrimPrefix(setClause, `UPDATE "origin_pools" SET `), ",")
			for i, assign := range assigns {
				if i >= len(args) {
					break
				}
				switch {
				case strings.Contains(assign, `"cluster_id"`):
					if v, ok := args[i].Value.(string); ok {
						c.db.pool.ClusterId = v
					}
				case strings.Contains(assign, `"governance"`):
					if v, ok := args[i].Value.([]byte); ok {
						c.db.pool.Governance = v
					}
				}
			}
		}
		return originPoolRow(c.db.pool), nil

	case strings.Contains(query, `DELETE FROM "sites"`) && strings.Contains(query, "RETURNING"):
		if len(c.db.enqueuedTombstones) > 0 {
			c.db.tombstonesBeforeDelete = true
		}
		deleted := c.db.site
		c.db.deletedSites++
		c.db.site = nil
		return siteRow(deleted), nil

	case strings.Contains(query, `DELETE FROM "origin_pools"`) && strings.Contains(query, "RETURNING"):
		return originPoolRow(c.db.pool), nil

	case strings.Contains(query, `FROM "sites"`):
		return siteRow(c.db.site), nil

	case strings.Contains(query, `FROM "site_domains"`):
		rows := make([][]driver.Value, len(c.db.domains))
		for i, d := range c.db.domains {
			rows[i] = []driver.Value{d.Id, d.SiteId, d.Hostname, d.CreatedAt}
		}
		return &siteCleanupRows{columns: mockSiteDomainCols, data: rows}, nil

	case strings.Contains(query, `FROM "origin_backends"`):
		rows := make([][]driver.Value, len(c.db.backends))
		for i, b := range c.db.backends {
			var hostHeader driver.Value
			if b.HostHeader != nil {
				hostHeader = *b.HostHeader
			}
			rows[i] = []driver.Value{b.Id, b.OriginPoolId, string(b.Protocol), b.Address, hostHeader, int64(b.Weight), int64(b.Priority), b.Enabled, b.CreatedAt}
		}
		return &siteCleanupRows{columns: mockOriginBackendCols, data: rows}, nil

	case strings.Contains(query, `FROM "origin_pools"`):
		return originPoolRow(c.db.pool), nil

	case strings.Contains(query, `FROM "site_certificates"`):
		return &siteCleanupRows{columns: []string{"site_id", "certificate_id"}}, nil

	case strings.Contains(query, `FROM "site_listener_configs"`):
		return &siteCleanupRows{
			columns: mockListenerCols,
			data: [][]driver.Value{{
				"listener-1", c.db.site.Id, true, int64(80), false, false, int64(443),
				false, false, string(model.TLSMinVersionTLS1_2), false, int64(31536000), false, false, false, now, now,
			}},
		}, nil

	case strings.Contains(query, `FROM "users"`):
		return &siteCleanupRows{
			columns: mockUserCols,
			data: [][]driver.Value{{
				"admin-1", "admin@example.test", "hash", "Admin", string(model.UserRoleADMIN),
				string(model.UserStatusACTIVE), nil, nil, int64(0), nil, nil, nil, nil, now, now,
			}},
		}, nil

	case strings.Contains(query, `FROM "clusters"`):
		clusterID := ""
		if len(args) > 0 {
			clusterID, _ = args[0].Value.(string)
		}
		return &siteCleanupRows{
			columns: mockClusterCols,
			data:    [][]driver.Value{{clusterID, "admin-1", clusterID, nil, now, now}},
		}, nil

	case strings.Contains(query, `FROM "nodes"`):
		clusterID := ""
		if len(args) > 0 {
			clusterID, _ = args[0].Value.(string)
		}
		nodes := c.db.nodesByCluster[clusterID]
		rows := make([][]driver.Value, 0, len(nodes))
		for _, n := range nodes {
			if n.Status == model.NodeStatusONLINE {
				rows = append(rows, []driver.Value{
					n.Id, n.ClusterId, n.Name, nil, nil, string(n.Status), nil, nil, nil,
					int64(0), int64(0), int64(0), nil, nil, nil, nil, int64(0), nil, now, now,
				})
			}
		}
		return &siteCleanupRows{columns: mockNodeCols, data: rows}, nil

	case strings.Contains(query, `FROM "node_credentials"`):
		nodeID := ""
		if len(args) > 0 {
			nodeID, _ = args[0].Value.(string)
		}
		return &siteCleanupRows{
			columns: mockNodeCredCols,
			data:    [][]driver.Value{{nodeID, "serial-1", now.Add(time.Hour), nil, nil, nil, nil, nil, nil}},
		}, nil

	case strings.Contains(query, `FROM "acme_challenges"`):
		return &siteCleanupRows{columns: []string{"id"}}, nil

	case strings.Contains(query, `INSERT INTO "config_versions"`):
		var cfg edgeprotocol.SiteConfig
		for _, arg := range args {
			if raw, ok := arg.Value.([]byte); ok && json.Unmarshal(raw, &cfg) == nil && cfg.SiteID != "" {
				c.db.createdConfigVersions = append(c.db.createdConfigVersions, cfg)
				break
			}
		}
		return &siteCleanupRows{
			columns: mockConfigVersionCols,
			data:    [][]driver.Value{{"cv-new", cfg.SiteID, int64(cfg.Version), []byte(`{}`), "hash", string(model.ConfigStatusDRAFT), now}},
		}, nil

	case strings.Contains(query, `INSERT INTO "publish_jobs"`):
		job := siteCleanupPublishJob{}
		for _, arg := range args {
			switch v := arg.Value.(type) {
			case int64:
				if job.version == 0 {
					job.version = v
				}
			case []byte:
				_ = json.Unmarshal(v, &job.targets)
			case string:
				if job.siteID == "" && strings.HasPrefix(v, "site-") {
					job.siteID = v
				}
			}
		}
		c.db.createdPublishJobs = append(c.db.createdPublishJobs, job)
		targetsJSON, _ := json.Marshal(job.targets)
		return &siteCleanupRows{
			columns: mockPublishJobCols,
			data: [][]driver.Value{{
				"job-new", job.siteID, job.version, targetsJSON, string(model.JobStatusPENDING),
				int64(0), int64(3), now, nil, nil, nil, nil, nil, nil, nil, nil, nil, now, now,
			}},
		}, nil

	default:
		return &siteCleanupRows{}, nil
	}
}

var (
	mockSiteCols          = []string{"id", "cluster_id", "creator_id", "name", "status", "origin_pool_id", "policy_id", "version", "created_at", "updated_at"}
	mockSiteDomainCols    = []string{"id", "site_id", "hostname", "created_at"}
	mockOriginBackendCols = []string{"id", "origin_pool_id", "protocol", "address", "host_header", "weight", "priority", "enabled", "created_at"}
	mockOriginPoolCols    = []string{"id", "cluster_id", "name", "scheduler", "governance", "created_at", "updated_at"}
	mockListenerCols      = []string{"id", "site_id", "http_enabled", "http_port", "redirect_http_to_https", "https_enabled", "https_port", "http2_enabled", "http3_enabled", "tls_min_version", "hsts_enabled", "hsts_max_age", "hsts_include_subdomains", "hsts_preload", "ocsp_stapling_enabled", "created_at", "updated_at"}
	mockUserCols          = []string{"id", "email", "password_hash", "name", "role", "status", "totp_secret", "totp_recovery_codes", "failed_login_attempts", "last_failed_login_at", "locked_until", "last_login_at", "password_changed_at", "created_at", "updated_at"}
	mockClusterCols       = []string{"id", "creator_id", "name", "primary_hostname", "created_at", "updated_at"}
	mockNodeCols          = []string{"id", "cluster_id", "name", "version", "heartbeat_at", "status", "install_error", "redis_available", "redis_status_error", "queue_records", "queue_bytes", "dropped_logs", "dropped_logs_at", "ssh_credential_id", "ssh_host", "ssh_port", "dns_priority", "online_since", "created_at", "updated_at"}
	mockNodeCredCols      = []string{"node_id", "certificate_serial", "certificate_not_after", "bootstrap_identity_encrypted", "previous_certificate_serial", "previous_certificate_valid_until", "rotation_csr_sha256", "rotation_certificate_pem", "revoked_at"}
	mockConfigVersionCols = []string{"id", "site_id", "version", "config_json", "hash", "status", "created_at"}
	mockPublishJobCols    = []string{"id", "site_id", "version", "targets", "status", "attempts", "max_attempts", "next_attempt_at", "lease_owner", "lease_until", "heartbeat_at", "idempotency_key", "cancel_requested_at", "timeout_at", "result_json", "compensation_json", "error", "created_at", "updated_at"}
)

func siteRow(s *model.Site) *siteCleanupRows {
	if s == nil {
		return &siteCleanupRows{columns: mockSiteCols}
	}
	var policyID driver.Value
	if s.PolicyId != nil {
		policyID = *s.PolicyId
	}
	return &siteCleanupRows{
		columns: mockSiteCols,
		data: [][]driver.Value{{
			s.Id, s.ClusterId, s.CreatorId, s.Name, string(s.Status),
			s.OriginPoolId, policyID, s.Version, s.CreatedAt, s.UpdatedAt,
		}},
	}
}

func originPoolRow(p *model.OriginPool) *siteCleanupRows {
	if p == nil {
		return &siteCleanupRows{columns: mockOriginPoolCols}
	}
	return &siteCleanupRows{
		columns: mockOriginPoolCols,
		data: [][]driver.Value{{
			p.Id, p.ClusterId, p.Name, p.Scheduler, []byte(p.Governance), p.CreatedAt, p.UpdatedAt,
		}},
	}
}

type siteCleanupRows struct {
	columns []string
	data    [][]driver.Value
	index   int
}

func (r *siteCleanupRows) Columns() []string { return r.columns }
func (r *siteCleanupRows) Close() error      { return nil }
func (r *siteCleanupRows) Next(dest []driver.Value) error {
	if r.index >= len(r.data) {
		return io.EOF
	}
	copy(dest, r.data[r.index])
	r.index++
	return nil
}

func newCleanupTestHarness(t *testing.T, state *siteCleanupDB) (*client.Client, *publisher.Service, *configseal.Sealer) {
	t.Helper()
	sqlDB := sql.OpenDB(siteCleanupConnector{db: state})
	t.Cleanup(func() { _ = sqlDB.Close() })
	orm := client.New(sqlDB)
	key := sha256.Sum256([]byte("sites-cleanup-test"))
	cipher, err := node.NewCredentialCipher(base64.StdEncoding.EncodeToString(key[:]))
	if err != nil {
		t.Fatal(err)
	}
	gw := edgecontrol.NewGateway(nil, orm, nil, nil, nil)
	publishSvc := publisher.New(orm, cipher, gw)
	return orm, publishSvc, configseal.New(cipher)
}

func defaultCleanupState() *siteCleanupDB {
	now := time.Now().UTC()
	gov, _ := json.Marshal(edgeprotocol.DefaultOriginPolicy())
	return &siteCleanupDB{
		site: &model.Site{
			Id: "site-1", ClusterId: "cluster-a", CreatorId: "admin-1",
			Name: "Demo", Status: model.SiteStatusACTIVE, OriginPoolId: "pool-1",
			Version: 3, CreatedAt: now, UpdatedAt: now,
		},
		pool: &model.OriginPool{
			Id: "pool-1", ClusterId: "cluster-a", Name: "Demo",
			Scheduler: "round_robin", Governance: gov, CreatedAt: now, UpdatedAt: now,
		},
		domains: []model.SiteDomain{{
			Id: "dom-1", SiteId: "site-1", Hostname: "example.test", CreatedAt: now,
		}},
		backends: []model.OriginBackend{{
			Id: "orig-1", OriginPoolId: "pool-1", Protocol: model.OriginProtocolHTTP,
			Address: "127.0.0.1:8080", Weight: 1, Priority: 0, Enabled: true, CreatedAt: now,
		}},
		nodesByCluster: map[string][]model.Node{
			"cluster-a": {
				{Id: "node-a-online", ClusterId: "cluster-a", Name: "a1", Status: model.NodeStatusONLINE},
				{Id: "node-a-offline", ClusterId: "cluster-a", Name: "a2", Status: model.NodeStatusOFFLINE},
				{Id: "node-a-disabled", ClusterId: "cluster-a", Name: "a3", Status: model.NodeStatusDISABLED},
			},
			"cluster-b": {
				{Id: "node-b-online", ClusterId: "cluster-b", Name: "b1", Status: model.NodeStatusONLINE},
			},
		},
		maxVersion: "4",
	}
}

func TestDeleteSiteEnqueuesClusterTombstonesBeforeDeleteAndWakesNodes(t *testing.T) {
	state := defaultCleanupState()
	orm, publishSvc, _ := newCleanupTestHarness(t, state)

	e := echo.New()
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/clusters/cluster-a/sites/site-1", nil)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	c.SetPathValues(echo.PathValues{
		{Name: "cluster_id", Value: "cluster-a"},
		{Name: "site_id", Value: "site-1"},
	})

	if err := deleteSite(orm, publishSvc)(c); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
	if state.deletedSites != 1 || !state.tombstonesBeforeDelete {
		t.Fatalf("expected tombstones enqueued inside tx before deleting site: deleted=%d beforeDelete=%t",
			state.deletedSites, state.tombstonesBeforeDelete)
	}
	if len(state.enqueuedTombstones) != 1 {
		t.Fatalf("enqueued tombstones = %d, want 1", len(state.enqueuedTombstones))
	}
	tomb := state.enqueuedTombstones[0]
	if !tomb.inTx || tomb.clusterID != "cluster-a" || tomb.siteID != "site-1" ||
		!tomb.config.Disabled || tomb.config.Version != 5 {
		t.Fatalf("unexpected tombstone: %+v", tomb)
	}
	if state.cancelledPublishJobs != 1 || state.failedDraftVersions != 1 {
		t.Fatalf("expected pending publish jobs cancelled and drafts failed: jobs=%d drafts=%d",
			state.cancelledPublishJobs, state.failedDraftVersions)
	}
	if len(state.cancelledAgentTasks) != 1 || state.cancelledAgentTasks[0] != "cluster-a" {
		t.Fatalf("cancelled agent tasks clusters = %v, want [cluster-a]", state.cancelledAgentTasks)
	}
	// Both online and offline non-disabled nodes in cluster-a should be woken after commit, never cluster-b.
	if len(state.wakeEvents) != 2 {
		t.Fatalf("wake events = %+v, want 2", state.wakeEvents)
	}
	for _, evt := range state.wakeEvents {
		if !evt.AfterCommit {
			t.Fatalf("node %s woken before transaction commit", evt.NodeID)
		}
		if evt.NodeID != "node-a-online" && evt.NodeID != "node-a-offline" {
			t.Fatalf("unexpected woken node: %s", evt.NodeID)
		}
	}
}

func TestUpdateDetailsCrossClusterMigrationCleansOldClusterAndPublishesNewCluster(t *testing.T) {
	state := defaultCleanupState()
	orm, publishSvc, sealer := newCleanupTestHarness(t, state)

	e := echo.New()
	req := httptest.NewRequest(http.MethodPatch, "/api/v1/clusters/cluster-a/sites/site-1", strings.NewReader(`{"cluster_id":"cluster-b"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	c.Set("auth.current_uid", "admin-1")
	c.SetPathValues(echo.PathValues{
		{Name: "cluster_id", Value: "cluster-a"},
		{Name: "site_id", Value: "site-1"},
	})

	if err := updateDetails(orm, publishSvc, sealer)(c); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}

	var envelope struct {
		Data siteDetails `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	resp := envelope.Data
	if resp.ClusterID != "cluster-b" || resp.Version != 5 {
		t.Fatalf("response = cluster=%q version=%d (body=%s), want cluster-b version 5", resp.ClusterID, resp.Version, rec.Body.String())
	}

	// Old cluster receives tombstones at version 5 (strictly above maxVersion 4).
	if len(state.enqueuedTombstones) != 1 {
		t.Fatalf("enqueued tombstones = %d, want 1", len(state.enqueuedTombstones))
	}
	tomb := state.enqueuedTombstones[0]
	if !tomb.inTx || tomb.clusterID != "cluster-a" || tomb.siteID != "site-1" ||
		!tomb.config.Disabled || tomb.config.Version != 5 {
		t.Fatalf("unexpected migration tombstone: %+v", tomb)
	}
	if state.deletedNodeVersions != 1 {
		t.Fatalf("expected old node_site_config_versions cleared, got %d", state.deletedNodeVersions)
	}

	// Only old cluster's nodes are woken for tombstone cleanup, after commit.
	if len(state.wakeEvents) != 2 {
		t.Fatalf("wake events = %+v, want 2", state.wakeEvents)
	}
	for _, evt := range state.wakeEvents {
		if !evt.AfterCommit {
			t.Fatalf("node %s woken before transaction commit", evt.NodeID)
		}
		if evt.NodeID == "node-b-online" {
			t.Fatal("target cluster node must not receive old-cluster tombstone wake")
		}
	}

	// New cluster receives an active publish job at version 6 (> tombstone version 5).
	if len(state.createdPublishJobs) != 1 {
		t.Fatalf("created publish jobs = %d, want 1", len(state.createdPublishJobs))
	}
	job := state.createdPublishJobs[0]
	if job.version != 6 {
		t.Fatalf("target publish version = %d, want 6 (> tombstone version 5)", job.version)
	}
	if len(job.targets) != 1 || job.targets[0].NodeID != "node-b-online" {
		t.Fatalf("target publish nodes = %+v, want [node-b-online]", job.targets)
	}
	if len(state.createdConfigVersions) != 1 || state.createdConfigVersions[0].Disabled || state.createdConfigVersions[0].Version != 6 {
		t.Fatalf("target config snapshot = %+v, want active v6", state.createdConfigVersions)
	}
}

func TestUpdateDetailsCrossClusterMigrationRollbackDoesNotWakeOldCluster(t *testing.T) {
	state := defaultCleanupState()
	state.failOriginPoolUpdate = true
	orm, publishSvc, sealer := newCleanupTestHarness(t, state)

	e := echo.New()
	req := httptest.NewRequest(http.MethodPatch, "/api/v1/clusters/cluster-a/sites/site-1", strings.NewReader(`{"cluster_id":"cluster-b"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	c.Set("auth.current_uid", "admin-1")
	c.SetPathValues(echo.PathValues{
		{Name: "cluster_id", Value: "cluster-a"},
		{Name: "site_id", Value: "site-1"},
	})

	if err := updateDetails(orm, publishSvc, sealer)(c); err == nil {
		t.Fatal("expected error from failing migration transaction")
	}
	if state.txRollbacks != 1 {
		t.Fatalf("txRollbacks = %d, want 1", state.txRollbacks)
	}
	if len(state.wakeEvents) != 0 {
		t.Fatalf("must not wake old cluster nodes after rollback: %+v", state.wakeEvents)
	}
	if len(state.createdPublishJobs) != 0 {
		t.Fatalf("must not enqueue publish after rollback: %+v", state.createdPublishJobs)
	}
}

func TestUpdateDetailsSameClusterDoesNotEnqueueTombstones(t *testing.T) {
	state := defaultCleanupState()
	orm, publishSvc, sealer := newCleanupTestHarness(t, state)

	e := echo.New()
	req := httptest.NewRequest(http.MethodPatch, "/api/v1/clusters/cluster-a/sites/site-1", strings.NewReader(`{"name":"Renamed"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	c.Set("auth.current_uid", "admin-1")
	c.SetPathValues(echo.PathValues{
		{Name: "cluster_id", Value: "cluster-a"},
		{Name: "site_id", Value: "site-1"},
	})

	if err := updateDetails(orm, publishSvc, sealer)(c); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if len(state.enqueuedTombstones) != 0 || len(state.wakeEvents) != 0 {
		t.Fatalf("same-cluster update must not enqueue tombstones or wakes: tombstones=%d wakes=%d",
			len(state.enqueuedTombstones), len(state.wakeEvents))
	}
	if len(state.createdPublishJobs) != 1 || len(state.createdPublishJobs[0].targets) != 1 ||
		state.createdPublishJobs[0].targets[0].NodeID != "node-a-online" {
		t.Fatalf("expected normal publish to cluster-a, got %+v", state.createdPublishJobs)
	}
}
