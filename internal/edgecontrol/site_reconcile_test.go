package edgecontrol

import (
	"context"
	"crypto/x509"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"
	"sync"
	"testing"

	"goveto-edge/internal/edgeprotocol"
	"goveto-edge/internal/storage/gen/client"
	"goveto-edge/internal/storage/gen/model"
	"goveto-edge/internal/storage/gen/query"
	"goveto-edge/internal/testutil"
)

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
	return driver.RowsAffected(1), nil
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

func TestHeartbeatCredentialAndReconciliationIntegration(t *testing.T) {
	db := testutil.Database(t)
	ctx := t.Context()
	user, err := db.User.Create().Set(query.User.Email.Set("heartbeat@example.test"), query.User.Name.Set("agent"), query.User.PasswordHash.Set("x")).Do(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cluster, err := db.Cluster.Create().Set(query.Cluster.Name.Set("edge"), query.Cluster.CreatorId.Set(user.Id)).Do(ctx)
	if err != nil {
		t.Fatal(err)
	}
	n, err := db.Node.Create().Set(query.Node.ClusterId.Set(cluster.Id), query.Node.Name.Set("test"), query.Node.Status.Set(model.NodeStatusPENDING)).Do(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.RawExec(ctx, `INSERT INTO node_credentials(node_id,certificate_serial,bootstrap_identity_encrypted) VALUES($1,'a','bootstrap')`, n.Id); err != nil {
		t.Fatal(err)
	}
	g := NewGateway(nil, db, nil, nil, nil)
	cert := &x509.Certificate{SerialNumber: big.NewInt(10)}
	beat := func(serial string, versions map[string]uint64) error {
		_, _, err := g.recordHeartbeat(ctx, n.Id, serial, edgeprotocol.NodeCacheConfig{}, versions, "", nil, nil)
		return err
	}
	exec := func(sql string) {
		t.Helper()
		if _, err := db.RawExec(ctx, sql, n.Id); err != nil {
			t.Fatal(err)
		}
	}
	for _, change := range []string{
		"UPDATE node_credentials SET revoked_at=NOW() WHERE node_id=$1",
		"UPDATE node_credentials SET certificate_serial='b' WHERE node_id=$1",
	} {
		exec("UPDATE node_credentials SET revoked_at=NULL,certificate_serial='a' WHERE node_id=$1")
		if err := g.authorize(ctx, n.Id, cert); err != nil {
			t.Fatal(err)
		}
		exec(change)
		if err := beat("a", nil); !errors.Is(err, errInvalidNodeCredential) {
			t.Fatalf("stale heartbeat: %v", err)
		}
		node, err := db.Node.FindUnique(ctx, query.Node.Id.Equals(n.Id))
		if err != nil || node.Status != model.NodeStatusPENDING || node.HeartbeatAt != nil {
			t.Fatalf("stale heartbeat changed node: %+v %v", node, err)
		}
	}
	exec("UPDATE node_credentials SET previous_certificate_serial='a',previous_certificate_valid_until=NOW()+INTERVAL '1 minute' WHERE node_id=$1")
	if err := beat("a", nil); err != nil {
		t.Fatal(err)
	}
	checkBootstrap := func(want bool) {
		t.Helper()
		c, err := db.NodeCredential.FindUnique(ctx, query.NodeCredential.NodeId.Equals(n.Id))
		if err != nil || (c.BootstrapIdentityEncrypted != nil) != want {
			t.Fatalf("bootstrap present want=%v err=%v", want, err)
		}
	}
	checkBootstrap(true)
	exec("UPDATE node_credentials SET previous_certificate_valid_until=NOW() WHERE node_id=$1")
	if err := beat("a", nil); !errors.Is(err, errInvalidNodeCredential) {
		t.Fatalf("expired previous certificate: %v", err)
	}
	versions := map[string]uint64{}
	for i := range 100 {
		versions[fmt.Sprintf("site-%03d", i)] = 5
	}
	active := &session{wake: make(chan struct{}, 8), cancel: func() {}}
	g.register(n.Id, active)
	// Disjoint reports race for the same per-node budget. Idempotency
	// alone cannot bound the number of tasks in this case.
	other := map[string]uint64{}
	for i := range 100 {
		other[fmt.Sprintf("other-%03d", i)] = 5
	}
	done := make(chan error, 2)
	for _, report := range []map[string]uint64{versions, other} {
		go func() { done <- beat("b", report) }()
	}
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	checkBootstrap(false)
	tasks, err := db.AgentTask.Query().Where(query.AgentTask.NodeId.Equals(n.Id)).Do(ctx)
	if err != nil || len(tasks) != maxOrphanTasksPerMinute || len(active.wake) != 1 {
		t.Fatalf("tasks=%d wakes=%d err=%v", len(tasks), len(active.wake), err)
	}
	exec("UPDATE agent_tasks SET updated_at=NOW()-INTERVAL '2 minutes',status='SUCCEEDED' WHERE node_id=$1")
	var failed, completed edgeprotocol.SiteConfig
	if err := json.Unmarshal(tasks[0].Payload, &failed); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(tasks[1].Payload, &completed); err != nil {
		t.Fatal(err)
	}
	if !failed.Disabled || failed.Version != 6 {
		t.Fatalf("invalid tombstone: %+v", failed)
	}
	if _, err := db.RawExec(ctx, "UPDATE agent_tasks SET status='FAILED' WHERE id=$1", tasks[0].Id); err != nil {
		t.Fatal(err)
	}
	if err := beat("b", map[string]uint64{failed.SiteID: 5, completed.SiteID: 4}); err != nil {
		t.Fatal(err)
	}
	pending, err := db.AgentTask.Query().Where(query.AgentTask.Status.Equals(model.JobStatusPENDING)).Do(ctx)
	if err != nil || len(pending) != 1 || pending[0].Id != tasks[0].Id || *pending[0].IdempotencyKey != n.Id+":site-tombstone:"+failed.SiteID+":6" {
		t.Fatalf("rearm=%+v err=%v", pending, err)
	}
}
