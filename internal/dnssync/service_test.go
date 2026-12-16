package dnssync

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"goveto-edge/internal/dnsprovider"
	"goveto-edge/internal/storage/gen/client"
	"goveto-edge/internal/storage/gen/model"
)

func TestNodeDNSOfflineGracePeriod(t *testing.T) {
	now := time.Date(2026, 7, 28, 8, 0, 0, 0, time.UTC)
	heartbeat := now.Add(-time.Minute)
	recentlyOffline := now.Add(-NodeDNSOfflineGracePeriod + time.Second)
	graceBoundary := now.Add(-NodeDNSOfflineGracePeriod)
	expiredOffline := now.Add(-NodeDNSOfflineGracePeriod - time.Second)

	tests := []struct {
		name string
		node model.Node
		want bool
	}{
		{name: "online", node: model.Node{Status: model.NodeStatusONLINE}, want: true},
		{name: "offline within grace", node: model.Node{Status: model.NodeStatusOFFLINE, HeartbeatAt: &heartbeat, UpdatedAt: recentlyOffline}, want: true},
		{name: "offline at grace boundary", node: model.Node{Status: model.NodeStatusOFFLINE, HeartbeatAt: &heartbeat, UpdatedAt: graceBoundary}},
		{name: "offline after grace", node: model.Node{Status: model.NodeStatusOFFLINE, HeartbeatAt: &heartbeat, UpdatedAt: expiredOffline}},
		{name: "offline without heartbeat", node: model.Node{Status: model.NodeStatusOFFLINE}},
		{name: "disabled", node: model.Node{Status: model.NodeStatusDISABLED, HeartbeatAt: &heartbeat, UpdatedAt: recentlyOffline}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := nodeEligibleForDNS(test.node, now); got != test.want {
				t.Fatalf("nodeEligibleForDNS() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestNormalizeLineKey(t *testing.T) {
	tests := map[string]string{
		"":          "default",
		" DEFAULT ": "default",
		" Telecom ": "telecom",
	}
	for input, want := range tests {
		if got := normalizeLineKey(input); got != want {
			t.Fatalf("normalizeLineKey(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestSameRecordSet(t *testing.T) {
	desired := []dnsprovider.Record{{Type: model.DNSRecordTypeAAAA, Value: "2001:0db8::1", Line: "DEFAULT"}}
	remote := []dnsprovider.Record{{Type: model.DNSRecordTypeAAAA, Value: "2001:db8::1", Line: "default"}}
	if !sameRecordSet(desired, remote) {
		t.Fatal("equivalent node record sets should not require synchronization")
	}
	if !sameRecordSet(nil, nil) {
		t.Fatal("two empty record sets should not require synchronization")
	}
	if sameRecordSet(nil, remote) {
		t.Fatal("a non-empty remote set must require synchronization")
	}
	if sameRecordSet(desired, append(remote, remote[0])) {
		t.Fatal("duplicate remote records must require synchronization")
	}
}

func TestRecordKeyNormalizesCase(t *testing.T) {
	left := key("EDGE.Example.com", model.DNSRecordTypeA, "192.0.2.1", "TELECOM")
	right := key("edge.example.com", model.DNSRecordTypeA, "192.0.2.1", "telecom")
	if left != right {
		t.Fatalf("equivalent record keys differ: %q != %q", left, right)
	}
}

func TestRecordKeyNormalizesEquivalentIPv6(t *testing.T) {
	left := key("edge.example.com", model.DNSRecordTypeAAAA, "2001:0db8:0:0::1", "default")
	right := key("edge.example.com", model.DNSRecordTypeAAAA, "2001:db8::1", "default")
	if left != right {
		t.Fatalf("equivalent IPv6 record keys differ: %q != %q", left, right)
	}
}

func TestCoalescePendingClusterActionTracksLatestConfig(t *testing.T) {
	job := model.DNSSyncJob{Action: model.DNSSyncActionUPSERT_CLUSTER}

	action, siteID, changed := coalescePendingAction(job, nil, model.DNSSyncActionDELETE_CLUSTER)
	if !changed || action != model.DNSSyncActionDELETE_CLUSTER || siteID != nil {
		t.Fatalf("disable coalesce = (%q, %v, %v)", action, siteID, changed)
	}

	job.Action = action
	job.SiteId = siteID
	action, siteID, changed = coalescePendingAction(job, nil, model.DNSSyncActionUPSERT_CLUSTER)
	if !changed || action != model.DNSSyncActionUPSERT_CLUSTER || siteID != nil {
		t.Fatalf("re-enable coalesce = (%q, %v, %v)", action, siteID, changed)
	}

	job.Action = action
	job.SiteId = siteID
	if _, _, changed = coalescePendingAction(job, nil, model.DNSSyncActionUPSERT_CLUSTER); changed {
		t.Fatal("identical pending cluster action should be reused")
	}
}

func TestClusterActionSupersedesPendingSiteAction(t *testing.T) {
	siteID := "site-1"
	job := model.DNSSyncJob{Action: model.DNSSyncActionUPSERT_SITE, SiteId: &siteID}
	action, pendingSiteID, changed := coalescePendingAction(job, nil, model.DNSSyncActionDELETE_CLUSTER)
	if !changed || action != model.DNSSyncActionDELETE_CLUSTER || pendingSiteID != nil {
		t.Fatalf("cluster coalesce = (%q, %v, %v)", action, pendingSiteID, changed)
	}
}

func TestRefreshPendingJobSetsMakesLatestActionImmediatelyRunnable(t *testing.T) {
	now := time.Date(2026, 8, 13, 8, 0, 0, 0, time.UTC)
	sets := refreshPendingJobSets(model.DNSSyncActionDELETE_CLUSTER, nil, now)
	got := make(map[string]any, len(sets))
	for _, set := range sets {
		got[set.Field] = set.Value
	}
	want := map[string]any{
		"action":              model.DNSSyncActionDELETE_CLUSTER,
		"attempts":            0,
		"next_attempt_at":     now,
		"lease_owner":         nil,
		"lease_until":         nil,
		"heartbeat_at":        nil,
		"cancel_requested_at": nil,
		"timeout_at":          nil,
		"result_json":         nil,
		"compensation_json":   nil,
		"error":               nil,
		"updated_at":          now,
		"site_id":             nil,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("refreshPendingJobSets() = %#v; want %#v", got, want)
	}
}

func TestResolveClusterActionUsesLockedConfigState(t *testing.T) {
	tests := []struct {
		name       string
		requested  model.DNSSyncAction
		config     *model.DNSProviderConfig
		want       model.DNSSyncAction
		configured bool
	}{
		{
			name: "late upsert cannot overwrite disabled delete", requested: model.DNSSyncActionUPSERT_CLUSTER,
			config: &model.DNSProviderConfig{Enabled: false}, want: model.DNSSyncActionDELETE_CLUSTER, configured: true,
		},
		{
			name: "late delete cannot overwrite re-enabled upsert", requested: model.DNSSyncActionDELETE_CLUSTER,
			config: &model.DNSProviderConfig{Enabled: true}, want: model.DNSSyncActionUPSERT_CLUSTER, configured: true,
		},
		{
			name: "deleted config does not enqueue stale work", requested: model.DNSSyncActionUPSERT_CLUSTER,
		},
		{
			name: "site action is unchanged", requested: model.DNSSyncActionUPSERT_SITE,
			want: model.DNSSyncActionUPSERT_SITE, configured: true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, configured := resolveClusterAction(test.requested, test.config)
			if got != test.want || configured != test.configured {
				t.Fatalf("resolveClusterAction() = (%q, %v); want (%q, %v)", got, configured, test.want, test.configured)
			}
		})
	}
}

func TestDroppedFromSelectionCountsNodesBeyondCandidateSet(t *testing.T) {
	selected := []NodeCandidate{candidate("a", 0, time.Now(), time.Now())}
	published := map[string]bool{"a": true, "b": true, "gone": true}
	got := droppedFromSelection(published, selected)
	want := []string{"b", "gone"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("droppedFromSelection() = %v, want %v", got, want)
	}
}

func TestPaceRemovalsDefersAndDrainsOverFollowUpPasses(t *testing.T) {
	service := &Service{}
	now := time.Now()
	policy := DefaultSchedulerPolicy()
	published := map[string]bool{}
	candidates := make([]NodeCandidate, 0, 10)
	for i := 0; i < 10; i++ {
		id := fmt.Sprintf("node-%02d", i)
		published[id] = true
		// Older UpdatedAt values are removed first when pacing defers.
		candidates = append(candidates, candidate(id, 0, now.Add(time.Duration(i)*time.Minute), now.Add(-time.Hour)))
	}
	selected := candidates[:6]

	// First pass: 4 dropped, at most floor(0.34*10)=3 may leave, so the
	// freshest dropped node stays published and a follow-up pass is required.
	result, deferred, err := service.paceRemovals(context.Background(), candidates, selected, published, policy, false)
	if err != nil {
		t.Fatal(err)
	}
	if !deferred {
		t.Fatal("pacing beyond the removal cap must report a deferral")
	}
	if got := selectedIDs(result); len(got) != 7 || got[6] != "node-09" {
		t.Fatalf("freshest dropped node must be deferred, got %v", got)
	}

	// The follow-up pass observes the three removals from the first pass and
	// drains the rest without another deferral.
	for _, id := range []string{"node-06", "node-07", "node-08"} {
		delete(published, id)
	}
	result, deferred, err = service.paceRemovals(context.Background(), candidates, selected, published, policy, false)
	if err != nil {
		t.Fatal(err)
	}
	if deferred {
		t.Fatalf("remaining removals must fit the cap, got %v", selectedIDs(result))
	}
	if got := selectedIDs(result); len(got) != 6 {
		t.Fatalf("deferred node must drain on the follow-up pass, got %v", got)
	}
}

func TestPaceRemovalsEnforcesCapWhenSelectionEmpty(t *testing.T) {
	now := time.Date(2026, 8, 17, 12, 0, 0, 0, time.UTC)
	dbState := newFakeDNSSyncDB()
	published := map[string]bool{}
	for i := 0; i < 10; i++ {
		id := fmt.Sprintf("node-%02d", i)
		published[id] = true
		heartbeat := now.Add(-10 * time.Minute)
		dbState.nodes[id] = model.Node{
			Id:          id,
			ClusterId:   "cluster-1",
			Name:        id,
			Status:      model.NodeStatusOFFLINE,
			HeartbeatAt: &heartbeat,
			CreatedAt:   now.Add(-24 * time.Hour),
			UpdatedAt:   now.Add(-6*time.Minute + time.Duration(i)*time.Second),
		}
		dbState.addresses[id] = []model.NodeAddress{{
			Id:        "addr-" + id,
			NodeId:    id,
			Address:   fmt.Sprintf("192.0.2.%d", i+1),
			CreatedAt: now.Add(-24 * time.Hour),
		}}
	}
	service := &Service{db: dbState.client(t)}

	// All nodes offline past grace period: candidates and selected are empty.
	// Pacing must still enforce MaxRemovalRatio (floor(0.34*10)=3), keeping
	// the 7 freshest nodes instead of wiping 100% of DNS in one pass.
	result, deferred, err := service.paceRemovals(context.Background(), nil, nil, published, DefaultSchedulerPolicy(), false)
	if err != nil {
		t.Fatal(err)
	}
	if !deferred {
		t.Fatal("empty selection with existing published nodes must be paced")
	}
	got := selectedIDs(result)
	if len(got) != 7 {
		t.Fatalf("expected 7 deferred nodes to remain published, got %d (%v)", len(got), got)
	}
	for _, item := range result {
		if len(item.Addresses) != 1 {
			t.Fatalf("deferred node %s missing loaded addresses: %+v", item.Node.Id, item.Addresses)
		}
	}
	// Oldest 3 nodes (node-00..node-02) leave first; freshest 7 stay.
	kept := map[string]bool{}
	for _, id := range got {
		kept[id] = true
	}
	for _, removed := range []string{"node-00", "node-01", "node-02"} {
		if kept[removed] {
			t.Fatalf("oldest offline node %s should have been removed first, got %v", removed, got)
		}
	}
	for i := 3; i < 10; i++ {
		id := fmt.Sprintf("node-%02d", i)
		if !kept[id] {
			t.Fatalf("freshest offline node %s should stay deferred, got %v", id, got)
		}
	}
}

func TestPaceRemovalsAllowsImmediateRemovalWhenAllPublishedNodesDeleted(t *testing.T) {
	dbState := newFakeDNSSyncDB()
	service := &Service{db: dbState.client(t)}
	published := map[string]bool{"deleted-a": true, "deleted-b": true, "deleted-c": true}

	result, deferred, err := service.paceRemovals(context.Background(), nil, nil, published, DefaultSchedulerPolicy(), false)
	if err != nil {
		t.Fatal(err)
	}
	if deferred || len(result) != 0 {
		t.Fatalf("deleted published nodes have no rows to defer, got %v deferred=%v", selectedIDs(result), deferred)
	}
}

func TestApplyPreservesExistingRecordsWhenUpsertFails(t *testing.T) {
	now := time.Date(2026, 8, 17, 12, 0, 0, 0, time.UTC)
	dbState := newFakeDNSSyncDB()
	oldProviderID := "rec-old"
	oldNodeID := "node-old"
	dbState.records["row-old"] = &model.DNSManagedRecord{
		Id:               "row-old",
		ClusterId:        "cluster-1",
		DnsLineKey:       "default",
		NodeId:           &oldNodeID,
		Hostname:         "edge.example.com",
		Type:             model.DNSRecordTypeA,
		Value:            "192.0.2.1",
		ProviderRecordId: &oldProviderID,
		Status:           model.DNSRecordStatusSYNCED,
		CreatedAt:        now.Add(-time.Hour),
		UpdatedAt:        now.Add(-time.Hour),
	}
	service := &Service{db: dbState.client(t)}

	newNodeID := "node-new"
	desired := []desiredRecord{{
		Record: dnsprovider.Record{
			Hostname: "edge.example.com",
			Type:     model.DNSRecordTypeA,
			Value:    "192.0.2.2",
			Line:     "default",
			TTL:      60,
		},
		NodeID: &newNodeID,
	}}
	remote := []dnsprovider.Record{{
		ID:       oldProviderID,
		Hostname: "edge.example.com",
		Type:     model.DNSRecordTypeA,
		Value:    "192.0.2.1",
		Line:     "default",
		TTL:      60,
	}}

	provider := &fakeDNSProvider{
		upsertErr: errors.New("provider rate limited"),
	}
	deletedKeys, err := service.apply(context.Background(), "cluster-1", provider, desired, remote)
	if err == nil {
		t.Fatal("apply must return upsert error")
	}
	if len(provider.deleted) != 0 || len(deletedKeys) != 0 {
		t.Fatalf("existing live records must not be deleted when upsert fails: deleted=%+v keys=%v", provider.deleted, deletedKeys)
	}
	if _, stillTracked := dbState.records["row-old"]; !stillTracked {
		t.Fatal("existing managed record row must remain tracked after failed upsert")
	}

	// Once the provider recovers on retry, the replacement upserts and the old
	// record is removed cleanly.
	provider.upsertErr = nil
	provider.upsertID = "rec-new"
	deletedKeys, err = service.apply(context.Background(), "cluster-1", provider, desired, remote)
	if err != nil {
		t.Fatalf("retry apply failed: %v", err)
	}
	if len(provider.deleted) != 1 || provider.deleted[0].Value != "192.0.2.1" {
		t.Fatalf("expected old record to be deleted after successful upsert, got %+v", provider.deleted)
	}
	if !deletedKeys[nodeRecordKey(remote[0])] {
		t.Fatalf("deletedKeys missing old record key: %v", deletedKeys)
	}
	if _, stillTracked := dbState.records["row-old"]; stillTracked {
		t.Fatal("old managed record row should be removed after successful replacement")
	}
}

type fakeDNSProvider struct {
	upsertID  string
	upsertErr error
	upserted  []dnsprovider.Record
	deleted   []dnsprovider.Record
}

func (f *fakeDNSProvider) Upsert(_ context.Context, record dnsprovider.Record) (string, error) {
	f.upserted = append(f.upserted, record)
	if f.upsertErr != nil {
		return "", f.upsertErr
	}
	return f.upsertID, nil
}

func (f *fakeDNSProvider) Delete(_ context.Context, record dnsprovider.Record) error {
	f.deleted = append(f.deleted, record)
	return nil
}

func (f *fakeDNSProvider) ListRecords(context.Context, string) ([]dnsprovider.Record, error) {
	return nil, nil
}

func (f *fakeDNSProvider) Capabilities() dnsprovider.Capabilities { return dnsprovider.Capabilities{} }

type fakeDNSSyncDB struct {
	mu        sync.Mutex
	nodes     map[string]model.Node
	addresses map[string][]model.NodeAddress
	records   map[string]*model.DNSManagedRecord
	nextID    int
}

func newFakeDNSSyncDB() *fakeDNSSyncDB {
	return &fakeDNSSyncDB{
		nodes:     map[string]model.Node{},
		addresses: map[string][]model.NodeAddress{},
		records:   map[string]*model.DNSManagedRecord{},
	}
}

func (db *fakeDNSSyncDB) client(t *testing.T) *client.Client {
	t.Helper()
	sqlDB := sql.OpenDB(fakeDNSSyncConnector{db: db})
	t.Cleanup(func() { _ = sqlDB.Close() })
	return client.New(sqlDB)
}

type fakeDNSSyncConnector struct{ db *fakeDNSSyncDB }

func (c fakeDNSSyncConnector) Connect(context.Context) (driver.Conn, error) {
	return fakeDNSSyncConn{db: c.db}, nil
}
func (c fakeDNSSyncConnector) Driver() driver.Driver { return fakeDNSSyncDriver{db: c.db} }

type fakeDNSSyncDriver struct{ db *fakeDNSSyncDB }

func (d fakeDNSSyncDriver) Open(string) (driver.Conn, error) {
	return fakeDNSSyncConn{db: d.db}, nil
}

type fakeDNSSyncConn struct{ db *fakeDNSSyncDB }

func (fakeDNSSyncConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("prepared statements unsupported")
}
func (fakeDNSSyncConn) Close() error              { return nil }
func (fakeDNSSyncConn) Begin() (driver.Tx, error) { return nil, errors.New("transactions unsupported") }

func (c fakeDNSSyncConn) QueryContext(_ context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	c.db.mu.Lock()
	defer c.db.mu.Unlock()

	switch {
	case strings.Contains(q, `FROM "nodes"`):
		rows := make([][]driver.Value, 0, len(args))
		for _, arg := range args {
			id, ok := arg.Value.(string)
			if !ok {
				continue
			}
			n, exists := c.db.nodes[id]
			if !exists {
				continue
			}
			rows = append(rows, nodeToDriverRow(n))
		}
		return &fakeRows{columns: nodeColumns, rows: rows}, nil

	case strings.Contains(q, `FROM "node_addresses"`):
		var rows [][]driver.Value
		if len(args) > 0 {
			if id, ok := args[0].Value.(string); ok {
				for _, addr := range c.db.addresses[id] {
					rows = append(rows, []driver.Value{addr.Id, addr.NodeId, addr.Address, addr.CreatedAt})
				}
			}
		}
		return &fakeRows{columns: nodeAddressColumns, rows: rows}, nil

	case strings.HasPrefix(q, `SELECT`) && strings.Contains(q, `FROM "dns_managed_records"`):
		clusterID := ""
		if len(args) > 0 {
			clusterID, _ = args[0].Value.(string)
		}
		rows := make([][]driver.Value, 0, len(c.db.records))
		for _, rec := range c.db.records {
			if clusterID == "" || rec.ClusterId == clusterID {
				rows = append(rows, managedRecordToDriverRow(rec))
			}
		}
		return &fakeRows{columns: managedRecordColumns, rows: rows}, nil

	case strings.HasPrefix(q, `INSERT INTO "dns_managed_records"`):
		c.db.nextID++
		rec := &model.DNSManagedRecord{
			Id:        fmt.Sprintf("row-gen-%d", c.db.nextID),
			CreatedAt: time.Now(),
			UpdatedAt: time.Now(),
		}
		applyInsertArgs(q, args, rec)
		c.db.records[rec.Id] = rec
		return &fakeRows{columns: managedRecordColumns, rows: [][]driver.Value{managedRecordToDriverRow(rec)}}, nil

	case strings.HasPrefix(q, `UPDATE "dns_managed_records"`):
		id, _ := args[len(args)-1].Value.(string)
		rec, exists := c.db.records[id]
		if !exists {
			return &fakeRows{columns: managedRecordColumns}, nil
		}
		applyUpdateArgs(q, args[:len(args)-1], rec)
		return &fakeRows{columns: managedRecordColumns, rows: [][]driver.Value{managedRecordToDriverRow(rec)}}, nil

	case strings.HasPrefix(q, `DELETE FROM "dns_managed_records"`):
		id, _ := args[0].Value.(string)
		rec, exists := c.db.records[id]
		if !exists {
			return &fakeRows{columns: managedRecordColumns}, nil
		}
		delete(c.db.records, id)
		return &fakeRows{columns: managedRecordColumns, rows: [][]driver.Value{managedRecordToDriverRow(rec)}}, nil

	default:
		return nil, fmt.Errorf("unexpected query: %s", q)
	}
}

var (
	nodeColumns = []string{
		"id", "cluster_id", "name", "version", "heartbeat_at", "status",
		"install_error", "redis_available", "redis_status_error", "queue_records",
		"queue_bytes", "dropped_logs", "dropped_logs_at", "ssh_credential_id",
		"ssh_host", "ssh_port", "dns_priority", "online_since", "created_at", "updated_at",
	}
	nodeAddressColumns   = []string{"id", "node_id", "address", "created_at"}
	managedRecordColumns = []string{
		"id", "cluster_id", "site_domain_id", "dns_line_id", "dns_line_key", "node_id",
		"hostname", "type", "value", "provider_record_id", "status", "last_error",
		"last_synced_at", "created_at", "updated_at",
	}
)

func nodeToDriverRow(n model.Node) []driver.Value {
	var heartbeat any
	if n.HeartbeatAt != nil {
		heartbeat = *n.HeartbeatAt
	}
	var onlineSince any
	if n.OnlineSince != nil {
		onlineSince = *n.OnlineSince
	}
	return []driver.Value{
		n.Id, n.ClusterId, n.Name, n.Version, heartbeat, string(n.Status),
		nil, n.RedisAvailable, nil, int64(n.QueueRecords),
		int64(n.QueueBytes), int64(n.DroppedLogs), nil, nil,
		nil, nil, int64(n.DnsPriority), onlineSince, n.CreatedAt, n.UpdatedAt,
	}
}

func managedRecordToDriverRow(r *model.DNSManagedRecord) []driver.Value {
	ptrString := func(s *string) any {
		if s == nil {
			return nil
		}
		return *s
	}
	ptrTime := func(t *time.Time) any {
		if t == nil {
			return nil
		}
		return *t
	}
	return []driver.Value{
		r.Id, r.ClusterId, ptrString(r.SiteDomainId), ptrString(r.DnsLineId), r.DnsLineKey, ptrString(r.NodeId),
		r.Hostname, string(r.Type), r.Value, ptrString(r.ProviderRecordId), string(r.Status), ptrString(r.LastError),
		ptrTime(r.LastSyncedAt), r.CreatedAt, r.UpdatedAt,
	}
}

func applyInsertArgs(q string, args []driver.NamedValue, rec *model.DNSManagedRecord) {
	start := strings.Index(q, "(")
	end := strings.Index(q, ")")
	if start < 0 || end <= start {
		return
	}
	cols := strings.Split(q[start+1:end], ",")
	for i, raw := range cols {
		if i >= len(args) {
			break
		}
		col := strings.Trim(strings.TrimSpace(raw), `"`)
		setManagedRecordField(rec, col, args[i].Value)
	}
}

func applyUpdateArgs(q string, args []driver.NamedValue, rec *model.DNSManagedRecord) {
	setIdx := strings.Index(q, " SET ")
	whereIdx := strings.Index(q, " WHERE ")
	if setIdx < 0 || whereIdx <= setIdx {
		return
	}
	assignments := strings.Split(q[setIdx+5:whereIdx], ",")
	argPos := 0
	for _, assign := range assignments {
		parts := strings.SplitN(assign, "=", 2)
		if len(parts) != 2 {
			continue
		}
		col := strings.Trim(strings.TrimSpace(parts[0]), `"`)
		rhs := strings.TrimSpace(parts[1])
		if strings.EqualFold(rhs, "NULL") {
			setManagedRecordField(rec, col, nil)
			continue
		}
		if argPos < len(args) {
			setManagedRecordField(rec, col, args[argPos].Value)
			argPos++
		}
	}
}

func setManagedRecordField(rec *model.DNSManagedRecord, col string, val any) {
	asStringPtr := func(v any) *string {
		if v == nil {
			return nil
		}
		s := fmt.Sprint(v)
		return &s
	}
	switch col {
	case "cluster_id":
		rec.ClusterId = fmt.Sprint(val)
	case "site_domain_id":
		rec.SiteDomainId = asStringPtr(val)
	case "dns_line_id":
		rec.DnsLineId = asStringPtr(val)
	case "dns_line_key":
		rec.DnsLineKey = fmt.Sprint(val)
	case "node_id":
		rec.NodeId = asStringPtr(val)
	case "hostname":
		rec.Hostname = fmt.Sprint(val)
	case "type":
		rec.Type = model.DNSRecordType(fmt.Sprint(val))
	case "value":
		rec.Value = fmt.Sprint(val)
	case "provider_record_id":
		rec.ProviderRecordId = asStringPtr(val)
	case "status":
		rec.Status = model.DNSRecordStatus(fmt.Sprint(val))
	case "last_error":
		rec.LastError = asStringPtr(val)
	case "last_synced_at":
		if t, ok := val.(time.Time); ok {
			rec.LastSyncedAt = &t
		} else {
			rec.LastSyncedAt = nil
		}
	case "updated_at":
		if t, ok := val.(time.Time); ok {
			rec.UpdatedAt = t
		}
	}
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
