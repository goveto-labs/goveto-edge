package purge

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"goveto-edge/internal/edgeprotocol"
	"goveto-edge/internal/storage/gen/client"
	"goveto-edge/internal/storage/gen/model"
)

func TestSameString(t *testing.T) {
	one := "one"
	otherOne := "one"
	two := "two"
	tests := []struct {
		left, right *string
		want        bool
	}{
		{want: true},
		{left: &one, right: &otherOne, want: true},
		{left: &one, right: &two},
		{left: &one},
	}
	for _, test := range tests {
		if got := sameString(test.left, test.right); got != test.want {
			t.Fatalf("sameString(%v, %v) = %v, want %v", test.left, test.right, got, test.want)
		}
	}
}

func TestTargetsOnlySelectsOnlineNodesWithActiveCredentials(t *testing.T) {
	now := time.Now().UTC()
	revokedAt := now.Add(-time.Hour)

	buildDB := func(ignoreSQLStatusFilter bool) *fakePurgeDB {
		db := newFakePurgeDB()
		db.ignoreSQLStatusFilter = ignoreSQLStatusFilter
		nodes := []model.Node{
			{Id: "node-online-1", ClusterId: "cluster-1", Name: "online-1", Status: model.NodeStatusONLINE},
			{Id: "node-online-2", ClusterId: "cluster-1", Name: "online-2", Status: model.NodeStatusONLINE},
			{Id: "node-online-no-cred", ClusterId: "cluster-1", Name: "no-cred", Status: model.NodeStatusONLINE},
			{Id: "node-online-revoked", ClusterId: "cluster-1", Name: "revoked", Status: model.NodeStatusONLINE},
			{Id: "node-offline", ClusterId: "cluster-1", Name: "offline", Status: model.NodeStatusOFFLINE},
			{Id: "node-disabled", ClusterId: "cluster-1", Name: "disabled", Status: model.NodeStatusDISABLED},
			{Id: "node-pending", ClusterId: "cluster-1", Name: "pending", Status: model.NodeStatusPENDING},
			{Id: "node-installing", ClusterId: "cluster-1", Name: "installing", Status: model.NodeStatusINSTALLING},
			{Id: "node-install-failed", ClusterId: "cluster-1", Name: "install-failed", Status: model.NodeStatusINSTALL_FAILED},
			{Id: "node-other-cluster", ClusterId: "cluster-2", Name: "other", Status: model.NodeStatusONLINE},
		}
		for _, n := range nodes {
			db.nodes[n.Id] = n
			if n.Id == "node-online-no-cred" {
				continue
			}
			cred := activeCredential(n.Id, now.Add(24*time.Hour))
			if n.Id == "node-online-revoked" {
				cred.RevokedAt = &revokedAt
			}
			db.credentials[n.Id] = cred
		}
		return db
	}

	for _, test := range []struct {
		name                  string
		ignoreSQLStatusFilter bool
	}{
		{name: "sql filters online status", ignoreSQLStatusFilter: false},
		{name: "defensive status check filters non-online rows", ignoreSQLStatusFilter: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			fakeDB := buildDB(test.ignoreSQLStatusFilter)
			service := &Service{db: fakeDB.client(t), concurrency: 4}

			targets, err := service.targets(context.Background(), "cluster-1")
			if err != nil {
				t.Fatalf("targets() error = %v", err)
			}

			got := make([]string, len(targets))
			for i, item := range targets {
				got[i] = item.NodeID
			}
			sort.Strings(got)
			want := []string{"node-online-1", "node-online-2"}
			if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
				t.Fatalf("targets() = %v, want %v", got, want)
			}
			if !fakeDB.sawOnlineStatusFilter {
				t.Fatal("expected nodes query to filter status = ONLINE in SQL")
			}
		})
	}
}

func TestExecuteSkipsOfflineNodesAndSucceeds(t *testing.T) {
	now := time.Now().UTC()
	fakeDB := newFakePurgeDB()
	fakeDB.sites["site-1"] = model.Site{Id: "site-1", ClusterId: "cluster-1", Name: "example", Status: model.SiteStatusACTIVE}
	for _, n := range []model.Node{
		{Id: "node-online-1", ClusterId: "cluster-1", Name: "online-1", Status: model.NodeStatusONLINE},
		{Id: "node-online-2", ClusterId: "cluster-1", Name: "online-2", Status: model.NodeStatusONLINE},
		{Id: "node-offline", ClusterId: "cluster-1", Name: "offline", Status: model.NodeStatusOFFLINE},
		{Id: "node-disabled", ClusterId: "cluster-1", Name: "disabled", Status: model.NodeStatusDISABLED},
	} {
		fakeDB.nodes[n.Id] = n
		fakeDB.credentials[n.Id] = activeCredential(n.Id, now.Add(24*time.Hour))
	}

	dispatcher := newFakeDispatcher(func(_ context.Context, nodeID, kind string, payload, result any) error {
		if nodeID == "node-offline" || nodeID == "node-disabled" {
			t.Errorf("non-online node %q should never be dispatched", nodeID)
			return context.DeadlineExceeded
		}
		if kind != edgeprotocol.TaskPurgeSite {
			t.Errorf("dispatch kind = %q, want %q", kind, edgeprotocol.TaskPurgeSite)
		}
		req, ok := payload.(edgeprotocol.PurgeRequest)
		if !ok || req.SiteID != "site-1" || req.Type != string(model.PurgeTypePREFIX) || len(req.Values) != 1 || req.Values[0] != "/assets/" {
			t.Errorf("unexpected purge payload: %#v", payload)
		}
		if out, ok := result.(*edgeprotocol.PurgeResult); ok {
			out.Type = string(model.PurgeTypePREFIX)
			if nodeID == "node-online-1" {
				out.Objects = 5
			} else {
				out.Objects = 8
			}
		}
		return nil
	})

	service := &Service{db: fakeDB.client(t), dispatcher: dispatcher, concurrency: 4}
	prefix := "/assets/"
	outcome := service.execute(context.Background(), &model.PurgeJob{
		Id:     "job-1",
		SiteId: "site-1",
		Type:   model.PurgeTypePREFIX,
		Value:  &prefix,
	})

	if outcome.Err != nil {
		t.Fatalf("execute() error = %v, want nil", outcome.Err)
	}
	if outcome.Retryable {
		t.Fatal("execute() should not be retryable on success")
	}
	if dispatcher.count("node-offline") != 0 {
		t.Fatalf("offline node dispatch count = %d, want 0", dispatcher.count("node-offline"))
	}
	if dispatcher.count("node-online-1") != 1 || dispatcher.count("node-online-2") != 1 {
		t.Fatalf("unexpected dispatch counts: %+v", dispatcher.countsSnapshot())
	}

	results := decodeOutcomeResults(t, outcome.Result)
	if len(results) != 2 {
		t.Fatalf("got %d results, want 2: %+v", len(results), results)
	}
	byNode := resultsByNode(results)
	if !byNode["node-online-1"].Success || byNode["node-online-1"].Objects != 5 {
		t.Fatalf("unexpected node-online-1 result: %+v", byNode["node-online-1"])
	}
	if !byNode["node-online-2"].Success || byNode["node-online-2"].Objects != 8 {
		t.Fatalf("unexpected node-online-2 result: %+v", byNode["node-online-2"])
	}
}

func TestExecuteNoOnlineNodesFailsFastWithoutDispatch(t *testing.T) {
	now := time.Now().UTC()
	fakeDB := newFakePurgeDB()
	fakeDB.sites["site-1"] = model.Site{Id: "site-1", ClusterId: "cluster-1", Name: "example", Status: model.SiteStatusACTIVE}
	for _, n := range []model.Node{
		{Id: "node-offline", ClusterId: "cluster-1", Name: "offline", Status: model.NodeStatusOFFLINE},
		{Id: "node-disabled", ClusterId: "cluster-1", Name: "disabled", Status: model.NodeStatusDISABLED},
		{Id: "node-installing", ClusterId: "cluster-1", Name: "installing", Status: model.NodeStatusINSTALLING},
	} {
		fakeDB.nodes[n.Id] = n
		fakeDB.credentials[n.Id] = activeCredential(n.Id, now.Add(24*time.Hour))
	}

	dispatcher := newFakeDispatcher(func(_ context.Context, nodeID, _ string, _, _ any) error {
		t.Errorf("unexpected dispatch to %q when no online nodes exist", nodeID)
		return nil
	})
	service := &Service{db: fakeDB.client(t), dispatcher: dispatcher, concurrency: 4}

	outcome := service.execute(context.Background(), &model.PurgeJob{
		Id:     "job-no-online",
		SiteId: "site-1",
		Type:   model.PurgeTypeALL,
	})

	if !errors.Is(outcome.Err, ErrNoPurgeableNodes) {
		t.Fatalf("execute() error = %v, want %v", outcome.Err, ErrNoPurgeableNodes)
	}
	if !outcome.Retryable {
		t.Fatal("execute() should be retryable when all nodes are temporarily offline")
	}
	if dispatcher.total() != 0 {
		t.Fatalf("total dispatches = %d, want 0", dispatcher.total())
	}
}

func TestExecuteRetrySkipsAlreadySucceededNodes(t *testing.T) {
	now := time.Now().UTC()
	fakeDB := newFakePurgeDB()
	fakeDB.sites["site-1"] = model.Site{Id: "site-1", ClusterId: "cluster-1", Name: "example", Status: model.SiteStatusACTIVE}
	for _, id := range []string{"node-1", "node-2"} {
		fakeDB.nodes[id] = model.Node{Id: id, ClusterId: "cluster-1", Name: id, Status: model.NodeStatusONLINE}
		fakeDB.credentials[id] = activeCredential(id, now.Add(24*time.Hour))
	}

	failNode2 := true
	dispatcher := newFakeDispatcher(func(_ context.Context, nodeID, _ string, _, result any) error {
		if nodeID == "node-2" && failNode2 {
			return errors.New("temporary network error")
		}
		if out, ok := result.(*edgeprotocol.PurgeResult); ok {
			if nodeID == "node-1" {
				out.Objects = 12
			} else {
				out.Objects = 7
			}
		}
		return nil
	})
	service := &Service{db: fakeDB.client(t), dispatcher: dispatcher, concurrency: 4}

	job := &model.PurgeJob{Id: "job-retry", SiteId: "site-1", Type: model.PurgeTypeALL}
	attempt1 := service.execute(context.Background(), job)
	if attempt1.Err == nil || !attempt1.Retryable {
		t.Fatalf("attempt 1 outcome = %+v, want retryable error", attempt1)
	}
	if dispatcher.count("node-1") != 1 || dispatcher.count("node-2") != 1 {
		t.Fatalf("attempt 1 dispatch counts = %+v, want 1 each", dispatcher.countsSnapshot())
	}

	// Simulate jobqueue persisting result_json between attempts.
	rawResult := encodeJSON(t, attempt1.Result)
	job.ResultJson = &rawResult
	failNode2 = false

	attempt2 := service.execute(context.Background(), job)
	if attempt2.Err != nil {
		t.Fatalf("attempt 2 error = %v, want nil", attempt2.Err)
	}
	if dispatcher.count("node-1") != 1 {
		t.Fatalf("node-1 should not be re-purged on retry: dispatch count = %d", dispatcher.count("node-1"))
	}
	if dispatcher.count("node-2") != 2 {
		t.Fatalf("node-2 should be retried once: dispatch count = %d", dispatcher.count("node-2"))
	}

	byNode := resultsByNode(decodeOutcomeResults(t, attempt2.Result))
	if !byNode["node-1"].Success || byNode["node-1"].Objects != 12 {
		t.Fatalf("node-1 result not preserved across retry: %+v", byNode["node-1"])
	}
	if !byNode["node-2"].Success || byNode["node-2"].Objects != 7 {
		t.Fatalf("unexpected node-2 result: %+v", byNode["node-2"])
	}
}

func TestExecuteRetrySucceedsWhenFailedNodeGoesOffline(t *testing.T) {
	now := time.Now().UTC()
	fakeDB := newFakePurgeDB()
	fakeDB.sites["site-1"] = model.Site{Id: "site-1", ClusterId: "cluster-1", Name: "example", Status: model.SiteStatusACTIVE}
	for _, id := range []string{"node-1", "node-2"} {
		fakeDB.nodes[id] = model.Node{Id: id, ClusterId: "cluster-1", Name: id, Status: model.NodeStatusONLINE}
		fakeDB.credentials[id] = activeCredential(id, now.Add(24*time.Hour))
	}

	dispatcher := newFakeDispatcher(func(_ context.Context, nodeID, _ string, _, result any) error {
		if nodeID == "node-2" {
			return context.DeadlineExceeded
		}
		if out, ok := result.(*edgeprotocol.PurgeResult); ok {
			out.Objects = 9
		}
		return nil
	})
	service := &Service{db: fakeDB.client(t), dispatcher: dispatcher, concurrency: 4}

	job := &model.PurgeJob{Id: "job-mid-offline", SiteId: "site-1", Type: model.PurgeTypeALL}
	attempt1 := service.execute(context.Background(), job)
	if attempt1.Err == nil || !attempt1.Retryable {
		t.Fatalf("attempt 1 outcome = %+v, want retryable error", attempt1)
	}

	// Simulate node-2 going OFFLINE before the retry.
	rawResult := encodeJSON(t, attempt1.Result)
	job.ResultJson = &rawResult
	node2 := fakeDB.nodes["node-2"]
	node2.Status = model.NodeStatusOFFLINE
	fakeDB.nodes["node-2"] = node2

	attempt2 := service.execute(context.Background(), job)
	if attempt2.Err != nil {
		t.Fatalf("attempt 2 error = %v, want nil", attempt2.Err)
	}
	if dispatcher.count("node-1") != 1 || dispatcher.count("node-2") != 1 {
		t.Fatalf("attempt 2 should not re-dispatch node-1 or offline node-2: %+v", dispatcher.countsSnapshot())
	}

	results := decodeOutcomeResults(t, attempt2.Result)
	if len(results) != 1 || results[0].NodeID != "node-1" || !results[0].Success || results[0].Objects != 9 {
		t.Fatalf("unexpected attempt 2 results: %+v", results)
	}
}

func TestExecuteRetryPreservesPriorProgressWhenAllNodesGoOffline(t *testing.T) {
	now := time.Now().UTC()
	fakeDB := newFakePurgeDB()
	fakeDB.sites["site-1"] = model.Site{Id: "site-1", ClusterId: "cluster-1", Name: "example", Status: model.SiteStatusACTIVE}
	fakeDB.nodes["node-1"] = model.Node{Id: "node-1", ClusterId: "cluster-1", Name: "node-1", Status: model.NodeStatusOFFLINE}
	fakeDB.credentials["node-1"] = activeCredential("node-1", now.Add(24*time.Hour))

	prior := encodeJSON(t, map[string]any{
		"results": []Result{
			{NodeID: "node-1", Success: true, Objects: 4},
			{NodeID: "node-2", Success: false, Error: "timeout"},
		},
	})
	service := &Service{db: fakeDB.client(t), concurrency: 4}
	outcome := service.execute(context.Background(), &model.PurgeJob{
		Id:         "job-preserve",
		SiteId:     "site-1",
		Type:       model.PurgeTypeALL,
		ResultJson: &prior,
	})

	if !errors.Is(outcome.Err, ErrNoPurgeableNodes) || !outcome.Retryable {
		t.Fatalf("outcome = %+v, want retryable ErrNoPurgeableNodes", outcome)
	}
	results := decodeOutcomeResults(t, outcome.Result)
	if len(results) != 1 || results[0].NodeID != "node-1" || !results[0].Success || results[0].Objects != 4 {
		t.Fatalf("prior succeeded results were not preserved: %+v", results)
	}
}

type fakeDispatcher struct {
	mu     sync.Mutex
	fn     func(ctx context.Context, nodeID, kind string, payload, result any) error
	counts map[string]int
}

func newFakeDispatcher(fn func(ctx context.Context, nodeID, kind string, payload, result any) error) *fakeDispatcher {
	return &fakeDispatcher{fn: fn, counts: map[string]int{}}
}

func (f *fakeDispatcher) Dispatch(ctx context.Context, nodeID, kind string, payload, result any) error {
	f.mu.Lock()
	f.counts[nodeID]++
	f.mu.Unlock()
	if f.fn != nil {
		return f.fn(ctx, nodeID, kind, payload, result)
	}
	return nil
}

func (f *fakeDispatcher) count(nodeID string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.counts[nodeID]
}

func (f *fakeDispatcher) total() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	sum := 0
	for _, c := range f.counts {
		sum += c
	}
	return sum
}

func (f *fakeDispatcher) countsSnapshot() map[string]int {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make(map[string]int, len(f.counts))
	for k, v := range f.counts {
		out[k] = v
	}
	return out
}

func encodeJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return json.RawMessage(b)
}

func decodeOutcomeResults(t *testing.T, result any) []Result {
	t.Helper()
	raw := encodeJSON(t, result)
	var payload jobResultPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("unmarshal outcome result: %v", err)
	}
	return payload.Results
}

func resultsByNode(results []Result) map[string]Result {
	out := make(map[string]Result, len(results))
	for _, r := range results {
		out[r.NodeID] = r
	}
	return out
}

type fakePurgeDB struct {
	mu                    sync.Mutex
	sites                 map[string]model.Site
	nodes                 map[string]model.Node
	credentials           map[string]model.NodeCredential
	ignoreSQLStatusFilter bool
	sawOnlineStatusFilter bool
}

func newFakePurgeDB() *fakePurgeDB {
	return &fakePurgeDB{
		sites:       map[string]model.Site{},
		nodes:       map[string]model.Node{},
		credentials: map[string]model.NodeCredential{},
	}
}

func (db *fakePurgeDB) client(t *testing.T) *client.Client {
	t.Helper()
	sqlDB := sql.OpenDB(fakePurgeConnector{db: db})
	t.Cleanup(func() { _ = sqlDB.Close() })
	return client.New(sqlDB)
}

type fakePurgeConnector struct{ db *fakePurgeDB }

func (c fakePurgeConnector) Connect(context.Context) (driver.Conn, error) {
	return fakePurgeConn{db: c.db}, nil
}
func (c fakePurgeConnector) Driver() driver.Driver { return fakePurgeDriver{db: c.db} }

type fakePurgeDriver struct{ db *fakePurgeDB }

func (d fakePurgeDriver) Open(string) (driver.Conn, error) {
	return fakePurgeConn{db: d.db}, nil
}

type fakePurgeConn struct{ db *fakePurgeDB }

func (fakePurgeConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("prepared statements unsupported")
}
func (fakePurgeConn) Close() error              { return nil }
func (fakePurgeConn) Begin() (driver.Tx, error) { return nil, errors.New("transactions unsupported") }

var (
	siteColumns = []string{
		"id", "cluster_id", "creator_id", "name", "status",
		"origin_pool_id", "policy_id", "version", "created_at", "updated_at",
	}
	nodeColumns = []string{
		"id", "cluster_id", "name", "version", "heartbeat_at", "status",
		"install_error", "redis_available", "redis_status_error",
		"queue_records", "queue_bytes", "dropped_logs", "dropped_logs_at",
		"ssh_credential_id", "ssh_host", "ssh_port", "dns_priority",
		"online_since", "created_at", "updated_at",
	}
	nodeCredentialColumns = []string{
		"node_id", "certificate_serial", "certificate_not_after",
		"bootstrap_identity_encrypted", "previous_certificate_serial",
		"previous_certificate_valid_until", "rotation_csr_sha256",
		"rotation_certificate_pem", "revoked_at",
	}
)

func (c fakePurgeConn) QueryContext(_ context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	c.db.mu.Lock()
	defer c.db.mu.Unlock()

	switch {
	case strings.Contains(q, `FROM "sites"`):
		var rows [][]driver.Value
		if len(args) > 0 {
			if id, ok := args[0].Value.(string); ok {
				if site, exists := c.db.sites[id]; exists {
					rows = append(rows, siteToDriverRow(site))
				}
			}
		}
		return &fakeRows{columns: siteColumns, rows: rows}, nil

	case strings.Contains(q, `FROM "nodes"`):
		clusterID := ""
		statusFilter := ""
		if len(args) > 0 {
			clusterID, _ = args[0].Value.(string)
		}
		if strings.Contains(q, `"status" =`) && len(args) > 1 {
			if status, ok := args[1].Value.(string); ok {
				statusFilter = status
				if status == string(model.NodeStatusONLINE) {
					c.db.sawOnlineStatusFilter = true
				}
			}
		}
		ids := make([]string, 0, len(c.db.nodes))
		for id := range c.db.nodes {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		rows := make([][]driver.Value, 0, len(ids))
		for _, id := range ids {
			n := c.db.nodes[id]
			if clusterID != "" && n.ClusterId != clusterID {
				continue
			}
			if !c.db.ignoreSQLStatusFilter && statusFilter != "" && string(n.Status) != statusFilter {
				continue
			}
			rows = append(rows, nodeToDriverRow(n))
		}
		return &fakeRows{columns: nodeColumns, rows: rows}, nil

	case strings.Contains(q, `FROM "node_credentials"`):
		var rows [][]driver.Value
		if len(args) > 0 {
			if nodeID, ok := args[0].Value.(string); ok {
				if cred, exists := c.db.credentials[nodeID]; exists {
					rows = append(rows, nodeCredentialToDriverRow(cred))
				}
			}
		}
		return &fakeRows{columns: nodeCredentialColumns, rows: rows}, nil
	}

	return nil, errors.New("unexpected query: " + q)
}

func siteToDriverRow(s model.Site) []driver.Value {
	var policyID any
	if s.PolicyId != nil {
		policyID = *s.PolicyId
	}
	return []driver.Value{
		s.Id, s.ClusterId, s.CreatorId, s.Name, string(s.Status),
		s.OriginPoolId, policyID, s.Version, s.CreatedAt, s.UpdatedAt,
	}
}

func nodeToDriverRow(n model.Node) []driver.Value {
	return []driver.Value{
		n.Id, n.ClusterId, n.Name, nullableStringValue(n.Version), nullableTimeValue(n.HeartbeatAt),
		string(n.Status), nullableStringValue(n.InstallError), n.RedisAvailable,
		nullableStringValue(n.RedisStatusError), n.QueueRecords, n.QueueBytes,
		n.DroppedLogs, nullableTimeValue(n.DroppedLogsAt), nullableStringValue(n.SshCredentialId),
		nullableStringValue(n.SshHost), nullableIntValue(n.SshPort), n.DnsPriority,
		nullableTimeValue(n.OnlineSince), n.CreatedAt, n.UpdatedAt,
	}
}

func activeCredential(nodeID string, expiresAt time.Time) model.NodeCredential {
	serial := "serial-" + nodeID
	return model.NodeCredential{
		NodeId:              nodeID,
		CertificateSerial:   &serial,
		CertificateNotAfter: &expiresAt,
	}
}

func nodeCredentialToDriverRow(c model.NodeCredential) []driver.Value {
	return []driver.Value{
		c.NodeId, nullableStringValue(c.CertificateSerial), nullableTimeValue(c.CertificateNotAfter),
		nullableStringValue(c.BootstrapIdentityEncrypted), nullableStringValue(c.PreviousCertificateSerial),
		nullableTimeValue(c.PreviousCertificateValidUntil), nullableStringValue(c.RotationCsrSha256),
		nullableStringValue(c.RotationCertificatePem), nullableTimeValue(c.RevokedAt),
	}
}

func nullableStringValue(v *string) driver.Value {
	if v == nil {
		return nil
	}
	return *v
}

func nullableTimeValue(v *time.Time) driver.Value {
	if v == nil {
		return nil
	}
	return *v
}

func nullableIntValue(v *int) driver.Value {
	if v == nil {
		return nil
	}
	return int64(*v)
}

type fakeRows struct {
	columns []string
	rows    [][]driver.Value
	index   int
}

func (r *fakeRows) Columns() []string { return r.columns }
func (r *fakeRows) Close() error      { return nil }

func (r *fakeRows) Next(dest []driver.Value) error {
	if r.index >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.index])
	r.index++
	return nil
}
