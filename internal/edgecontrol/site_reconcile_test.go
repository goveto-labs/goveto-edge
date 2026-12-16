package edgecontrol

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"

	"goveto-edge/internal/edgeprotocol"
	"goveto-edge/internal/storage/gen/client"
)

func TestSiteTombstoneDeduplicatesCompletedVersion(t *testing.T) {
	for _, fragment := range []string{
		"t.status IN ('PENDING','RUNNING','SUCCEEDED')",
		"t.payload->>'site_id'=$6",
		"(t.payload->>'disabled')::boolean",
		"(t.payload->>'version')::numeric,0) >= $7::numeric",
		"ON CONFLICT (idempotency_key) DO NOTHING",
	} {
		if !strings.Contains(enqueueSiteTombstoneSQL, fragment) {
			t.Fatalf("site tombstone SQL missing %q: %s", fragment, enqueueSiteTombstoneSQL)
		}
	}
}

func TestClusterSiteTombstoneSQLTargetsNonDisabledClusterNodesWithoutTimeout(t *testing.T) {
	for _, fragment := range []string{
		"WHERE n.cluster_id=$1 AND n.status <> 'DISABLED' AND c.revoked_at IS NULL",
		"t.status IN ('PENDING','RUNNING','SUCCEEDED')",
		"ON CONFLICT (idempotency_key) DO NOTHING",
		"RETURNING node_id::text AS node_id",
	} {
		if !strings.Contains(enqueueClusterSiteTombstonesSQL, fragment) {
			t.Fatalf("cluster tombstone SQL missing %q: %s", fragment, enqueueClusterSiteTombstonesSQL)
		}
	}
	if strings.Contains(enqueueClusterSiteTombstonesSQL, "timeout_at") {
		t.Fatalf("cluster tombstone SQL must omit timeout_at so offline nodes still converge: %s", enqueueClusterSiteTombstonesSQL)
	}
}

type reconcileRecordedOp struct {
	query string
	args  []driver.NamedValue
}

type reconcileStubState struct {
	mu           sync.Mutex
	ops          []reconcileRecordedOp
	rearmRows    int64
	insertRows   int64
	clusterNodes []string
}

type reconcileStubConnector struct{ state *reconcileStubState }

func (c reconcileStubConnector) Connect(context.Context) (driver.Conn, error) {
	return &reconcileStubConn{state: c.state}, nil
}

func (c reconcileStubConnector) Driver() driver.Driver { return reconcileStubDriver{state: c.state} }

type reconcileStubDriver struct{ state *reconcileStubState }

func (d reconcileStubDriver) Open(string) (driver.Conn, error) {
	return &reconcileStubConn{state: d.state}, nil
}

type reconcileStubConn struct{ state *reconcileStubState }

func (*reconcileStubConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("prepared statements unsupported")
}

func (*reconcileStubConn) Close() error { return nil }

func (*reconcileStubConn) Begin() (driver.Tx, error) { return reconcileStubTx{}, nil }

func (*reconcileStubConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	return reconcileStubTx{}, nil
}

type reconcileStubTx struct{}

func (reconcileStubTx) Commit() error   { return nil }
func (reconcileStubTx) Rollback() error { return nil }

func (c *reconcileStubConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	copied := append([]driver.NamedValue(nil), args...)
	c.state.ops = append(c.state.ops, reconcileRecordedOp{query: query, args: copied})
	switch {
	case strings.Contains(query, "WHERE idempotency_key=$1 AND status IN ('FAILED','DEAD_LETTER','CANCELLED')"):
		return driver.RowsAffected(c.state.rearmRows), nil
	case strings.Contains(query, "INSERT INTO agent_tasks"):
		return driver.RowsAffected(c.state.insertRows), nil
	default:
		return driver.RowsAffected(1), nil
	}
}

func (c *reconcileStubConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	copied := append([]driver.NamedValue(nil), args...)
	c.state.ops = append(c.state.ops, reconcileRecordedOp{query: query, args: copied})
	if strings.Contains(query, "RETURNING node_id::text AS node_id") {
		rows := make([][]driver.Value, len(c.state.clusterNodes))
		for i, nodeID := range c.state.clusterNodes {
			rows[i] = []driver.Value{nodeID}
		}
		return &reconcileStubRows{columns: []string{"node_id"}, data: rows}, nil
	}
	return &reconcileStubRows{}, nil
}

type reconcileStubRows struct {
	columns []string
	data    [][]driver.Value
	index   int
}

func (r *reconcileStubRows) Columns() []string { return r.columns }
func (r *reconcileStubRows) Close() error      { return nil }
func (r *reconcileStubRows) Next(dest []driver.Value) error {
	if r.index >= len(r.data) {
		return io.EOF
	}
	copy(dest, r.data[r.index])
	r.index++
	return nil
}

func TestEnqueueClusterSiteTombstonesTxCancelsPendingAndQueuesTombstones(t *testing.T) {
	state := &reconcileStubState{clusterNodes: []string{"node-online", "node-offline"}}
	sqlDB := sql.OpenDB(reconcileStubConnector{state: state})
	t.Cleanup(func() { _ = sqlDB.Close() })
	db := client.New(sqlDB)

	nodeIDs, err := EnqueueClusterSiteTombstonesTx(context.Background(), db, "cluster-a", "site-1", 7)
	if err != nil {
		t.Fatal(err)
	}
	if len(nodeIDs) != 2 || nodeIDs[0] != "node-online" || nodeIDs[1] != "node-offline" {
		t.Fatalf("enqueued nodeIDs = %v, want [node-online node-offline]", nodeIDs)
	}
	if len(state.ops) != 2 {
		t.Fatalf("executed %d SQL ops, want 2", len(state.ops))
	}

	cancelOp := state.ops[0]
	if !strings.Contains(cancelOp.query, "UPDATE agent_tasks SET status='CANCELLED'") {
		t.Fatalf("first op should cancel pending apply tasks, got: %s", cancelOp.query)
	}
	if cancelOp.args[0].Value != edgeprotocol.TaskApplySiteConfig ||
		cancelOp.args[1].Value != "site-1" ||
		cancelOp.args[2].Value != "cluster-a" ||
		cancelOp.args[3].Value != "7" {
		t.Fatalf("unexpected cancel args: %#v", cancelOp.args)
	}

	insertOp := state.ops[1]
	if !strings.Contains(insertOp.query, "INSERT INTO agent_tasks") {
		t.Fatalf("second op should insert cluster tombstones, got: %s", insertOp.query)
	}
	if insertOp.args[0].Value != "cluster-a" ||
		insertOp.args[1].Value != edgeprotocol.TaskApplySiteConfig ||
		insertOp.args[3].Value != "site-1" ||
		insertOp.args[4].Value != "7" {
		t.Fatalf("unexpected insert args: %#v", insertOp.args)
	}
	rawPayload, ok := insertOp.args[2].Value.([]byte)
	if !ok {
		t.Fatalf("payload arg type = %T, want []byte", insertOp.args[2].Value)
	}
	var cfg edgeprotocol.SiteConfig
	if err := json.Unmarshal(rawPayload, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.SiteID != "site-1" || cfg.Version != 7 || !cfg.Disabled {
		t.Fatalf("tombstone payload = %+v, want disabled site-1 v7", cfg)
	}
}

func TestEnqueueClusterSiteTombstonesTxValidatesInputs(t *testing.T) {
	if _, err := EnqueueClusterSiteTombstonesTx(context.Background(), nil, "", "site-1", 1); err == nil {
		t.Fatal("expected error for empty cluster_id")
	}
	if _, err := EnqueueClusterSiteTombstonesTx(context.Background(), nil, "cluster-a", "", 1); err == nil {
		t.Fatal("expected error for empty site_id")
	}
	if _, err := EnqueueClusterSiteTombstonesTx(context.Background(), nil, "cluster-a", "site-1", 0); err == nil {
		t.Fatal("expected error for version 0")
	}
}

func TestGatewayWakeNodesSignalsAndDeduplicates(t *testing.T) {
	var nilGateway *Gateway
	nilGateway.WakeNodes(context.Background(), []string{"node-1"})

	gateway := NewGateway(nil, nil, nil, nil, nil)
	s1 := &session{cancel: func() {}, wake: make(chan struct{}, 2), owner: "s1"}
	s2 := &session{cancel: func() {}, wake: make(chan struct{}, 2), owner: "s2"}
	s3 := &session{cancel: func() {}, wake: make(chan struct{}, 2), owner: "s3"}
	gateway.register("node-1", s1)
	gateway.register("node-2", s2)
	gateway.register("node-3", s3)

	gateway.WakeNodes(context.Background(), []string{"node-1", "", "node-1", "node-2"})

	if len(s1.wake) != 1 {
		t.Fatalf("node-1 wake signals = %d, want 1", len(s1.wake))
	}
	if len(s2.wake) != 1 {
		t.Fatalf("node-2 wake signals = %d, want 1", len(s2.wake))
	}
	if len(s3.wake) != 0 {
		t.Fatalf("unrelated node-3 should not be woken, got %d signals", len(s3.wake))
	}
}

func TestEnsureSiteTombstoneRearmsFailedOrInsertsAtNextVersion(t *testing.T) {
	t.Run("rearms failed tombstone without duplicate insert", func(t *testing.T) {
		state := &reconcileStubState{rearmRows: 1}
		sqlDB := sql.OpenDB(reconcileStubConnector{state: state})
		t.Cleanup(func() { _ = sqlDB.Close() })
		gw := NewGateway(nil, client.New(sqlDB), nil, nil, nil)
		s := &session{cancel: func() {}, wake: make(chan struct{}, 1), owner: "s1"}
		gw.register("node-1", s)

		if err := gw.ensureSiteTombstone(context.Background(), "node-1", "site-1", 5); err != nil {
			t.Fatal(err)
		}
		if len(s.wake) != 1 {
			t.Fatal("expected node-1 to be woken after rearm")
		}
		// Expect rearm UPDATE + pg_notify (no INSERT).
		for _, op := range state.ops {
			if strings.Contains(op.query, "INSERT INTO agent_tasks") {
				t.Fatalf("did not expect INSERT after rearm succeeded: %s", op.query)
			}
		}
		if state.ops[0].args[0].Value != "node-1:site-tombstone:site-1:6" || state.ops[0].args[4].Value != "6" {
			t.Fatalf("rearm args = %#v, want version 6", state.ops[0].args)
		}
	})

	t.Run("inserts new tombstone comparing against version reported+1", func(t *testing.T) {
		state := &reconcileStubState{rearmRows: 0, insertRows: 1}
		sqlDB := sql.OpenDB(reconcileStubConnector{state: state})
		t.Cleanup(func() { _ = sqlDB.Close() })
		gw := NewGateway(nil, client.New(sqlDB), nil, nil, nil)
		s := &session{cancel: func() {}, wake: make(chan struct{}, 1), owner: "s1"}
		gw.register("node-1", s)

		if err := gw.ensureSiteTombstone(context.Background(), "node-1", "site-1", 5); err != nil {
			t.Fatal(err)
		}
		if len(s.wake) != 1 {
			t.Fatal("expected node-1 to be woken after insert")
		}
		if len(state.ops) < 2 || !strings.Contains(state.ops[1].query, "INSERT INTO agent_tasks") {
			t.Fatalf("expected INSERT as second op, got %#v", state.ops)
		}
		// $7 must be "6" (reportedVersion + 1), not "5".
		if state.ops[1].args[6].Value != "6" {
			t.Fatalf("tombstone dedup version arg = %v, want 6", state.ops[1].args[6].Value)
		}
	})
}
