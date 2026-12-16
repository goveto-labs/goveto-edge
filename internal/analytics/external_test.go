package analytics

import (
	"context"
	"encoding/base64"
	"math"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	schema "goveto-edge/configs/analytics"
	"goveto-edge/internal/node"
	"goveto-edge/internal/settings"
	"goveto-edge/internal/storage"
)

func TestLogServerURL(t *testing.T) {
	const raw = "postgresql://logs:secret%40key@db.example:5432/logs"
	u, err := logServerURL(raw)
	if err != nil || u.Query().Get("sslmode") != "verify-full" {
		t.Fatalf("default TLS: %v", err)
	}
	for _, bad := range []string{
		"", "postgres://host/db", "postgres://user@host/db", "postgres://user:pass@/db",
		raw + "?service=foo", raw + "?sslmode=require&host=other",
		raw + "?sslmode=disable&sslmode=require", raw + "?sslkey=/local/file",
		"postgres://u:p@one,two/db",
	} {
		if _, err := logServerURL(bad); err == nil || strings.Contains(err.Error(), "secret@key") {
			t.Fatal("unsafe URL accepted or exposed")
		}
	}
}

// Use two disposable, empty databases on a TimescaleDB test instance.
func TestExternalLogServerIntegration(t *testing.T) {
	local, remote := os.Getenv("LOG_TEST_DEFAULT_URL"), os.Getenv("LOG_TEST_EXTERNAL_URL")
	if local == "" || remote == "" {
		t.Skip("requires two disposable TimescaleDB databases")
	}
	ctx := context.Background()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	db, orm, err := storage.OpenPostgreSQL(ctx, local)
	check(err)
	defer db.Close()
	_, err = db.ExecContext(ctx, `CREATE TABLE dynamic_settings (key text PRIMARY KEY,value_json jsonb NOT NULL,description text,updated_at timestamptz NOT NULL)`)
	check(err)
	pool, err := storage.OpenAnalyticsPostgreSQL(ctx, local, 4)
	check(err)
	defer pool.Close()
	_, err = storage.InitAnalyticsSchema(ctx, pool, schema.FS)
	check(err)
	cfg := settings.New(orm, nil)
	oldKey := base64.StdEncoding.EncodeToString(make([]byte, 32))
	cipher, err := node.NewCredentialCipher(oldKey)
	check(err)
	s := NewStore(pool, 5*time.Second)
	check(s.StartLogServer(ctx, cfg, cipher, 4))
	defer s.Close()
	verifyDays := func(db *pgxpool.Pool, want int) {
		t.Helper()
		var ok bool
		check(db.QueryRow(ctx, `SELECT (config->>'drop_after')::interval = make_interval(days => $1)
 FROM timescaledb_information.jobs WHERE proc_name='policy_retention'
 AND hypertable_schema='analytics' AND hypertable_name='web_request_logs'`, want).Scan(&ok))
		if !ok {
			t.Fatalf("raw log retention differs from %d days", want)
		}
	}
	verifyDays(pool, 7)
	if status := s.LogServerStatus(); status.DefaultRetentionDays != 7 || status.ExternalRetentionDays != 7 {
		t.Fatalf("unexpected initial retention: %+v", status)
	}
	check(s.UpdateRawRetention(ctx, cfg, false, 1))
	verifyDays(pool, 1)
	days := 30
	check(s.UpdateLogServer(ctx, cfg, cipher, remote, &days))
	verifyDays(s.logDB(), 30)
	check(s.UpdateRawRetention(ctx, cfg, true, 14))
	verifyDays(s.logDB(), 14)
	verifyDays(pool, 1)
	check(s.UpdateRawRetention(ctx, cfg, false, 2))
	verifyDays(pool, 2)
	verifyDays(s.logDB(), 14)
	if !s.LogServerStatus().Active {
		t.Fatal("external inactive")
	}
	var saved logServerSetting
	_, err = cfg.Get(ctx, logServerKey, &saved)
	check(err)
	if saved.Secret == "" || strings.Contains(saved.Secret, remote) {
		t.Fatal("expected encrypted setting")
	}
	if err = s.UpdateLogServer(ctx, cfg, cipher, "invalid", nil); err == nil || !s.LogServerStatus().Active {
		t.Fatal("invalid replacement changed active server")
	}
	unreachable, err := url.Parse(remote)
	check(err)
	unreachable.Host = "127.0.0.1:1"
	unreachable.User = url.UserPassword("test", "password-marker")
	if err = s.UpdateLogServer(ctx, cfg, cipher, unreachable.String(), nil); err == nil || strings.Contains(err.Error(), "password-marker") || !s.LogServerStatus().Active {
		t.Fatal("failed connection exposed credentials or disabled working server")
	}
	event := WebRequestLog{
		EventTime: time.Now().Add(-time.Minute), ClusterID: uuid.NewString(), NodeID: uuid.NewString(),
		SiteID: uuid.NewString(), ClientIP: netip.MustParseAddr("192.0.2.1"), StatusCode: 200,
	}
	write := func(id uint64) {
		t.Helper()
		event.SourceLogID = id
		inserted, err := s.Insert(ctx, []WebRequestLog{event})
		check(err)
		if len(inserted) != 1 {
			t.Fatal("missing insert")
		}
	}
	verify := func(store *Store, want int) {
		t.Helper()
		items, err := store.NodeRequestLogs(ctx, event.ClusterID, event.NodeID, 10)
		check(err)
		if len(items) != want {
			t.Fatalf("got %d logs, want %d", len(items), want)
		}
	}
	original := NewStore(pool, 0)
	write(1)
	recent := event.EventTime
	event.EventTime = recent.Add(-8 * 24 * time.Hour)
	write(99)
	event.EventTime = recent
	page, err := s.SiteRequestLogs(ctx, event.ClusterID, event.SiteID, "", 1, 100)
	check(err)
	if page.Total != 1 || len(page.Items) != 1 {
		t.Fatalf("outside-window logs returned: %d", page.Total)
	}
	verify(s, 1)
	verify(original, 0)
	peer := NewStore(pool, 0)
	check(peer.StartLogServer(ctx, cfg, cipher, 4))
	defer peer.Close()
	s.logDB().Close()
	write(2)
	verify(original, 1)
	if s.LogServerStatus().Active {
		t.Fatal("failed to fall back")
	}
	check(s.UpdateRawRetention(ctx, cfg, true, 21))
	verifyDays(peer.logDB(), 14)
	peer.external.refresh(ctx, cfg, cipher)
	verifyDays(peer.logDB(), 21)
	s.external.refresh(ctx, cfg, cipher)
	verifyDays(s.logDB(), 21)
	write(3)
	verify(s, 2)
	newKey := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("a", 32)))
	ring, err := node.NewCredentialCipherKeyring(newKey, oldKey)
	check(err)
	check(RewrapLogServer(ctx, cfg, ring))
	current, err := node.NewCredentialCipher(newKey)
	check(err)
	replica := NewStore(pool, 0)
	check(replica.StartLogServer(ctx, cfg, current, 4))
	defer replica.Close()
	verify(replica, 2)
	verifyDays(pool, 2)
	verifyDays(replica.logDB(), 21)
	if status := replica.LogServerStatus(); status.DefaultRetentionDays != 2 || status.ExternalRetentionDays != 21 {
		t.Fatalf("bad retention after rotation: %+v", status)
	}
	// Keep a connection checked out while the old pool drains.
	held, err := s.logDB().Acquire(ctx)
	check(err)
	defer held.Release()
	updated := make(chan error, 1)
	go func() { updated <- s.UpdateLogServer(ctx, cfg, cipher, "", nil) }()
	deadline := time.Now().Add(3 * time.Second)
	for s.external.active.Load() != nil && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	status := make(chan LogServerStatus, 1)
	go func() { status <- s.LogServerStatus() }()
	select {
	case got := <-status:
		if got.Active || got.Configured {
			t.Fatalf("stale server during drain: %+v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("status blocked on pool drain")
	}
	held.Release()
	check(<-updated)
	replica.external.refresh(ctx, cfg, current)
	if replica.LogServerStatus().Configured {
		t.Fatal("replica did not switch back")
	}
	verifyDays(pool, 2)
	write(4)
	verify(original, 2)
	if s.LogServerStatus().Configured {
		t.Fatal("server still configured")
	}
}

func TestTestLogServerValidation(t *testing.T) {
	cipher, err := node.NewCredentialCipher(base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	store := NewStore(nil, 0)

	if _, err := store.TestLogServer(context.Background(), cipher, ""); err == nil {
		t.Fatal("expected error when no URL provided and no external server configured")
	}
	if _, err := store.TestLogServer(context.Background(), cipher, "postgres://user:secret-pass@127.0.0.1:1/logs"); err == nil || strings.Contains(err.Error(), "secret-pass") {
		t.Fatalf("expected sanitized connection error, got %v", err)
	}
	if _, err := store.TestLogServer(context.Background(), cipher, "postgres://invalid"); err == nil {
		t.Fatal("expected invalid URL error")
	}
}

func TestRawRetentionBounds(t *testing.T) {
	for _, days := range []int{-1, 0, 1, 3650, 3651} {
		if (validateRawRetention(days) == nil) != (days >= 1 && days <= 3650) {
			t.Errorf("incorrect validation for %d", days)
		}
	}
}

func TestRawQueryBounds(t *testing.T) {
	now := time.Now()
	for _, from := range []time.Time{now, now.Add(time.Hour), now.Add(-MaxReportWindow - time.Second)} {
		if ValidateReportPeriod(from, now) == nil {
			t.Fatal("invalid report period accepted")
		}
	}
	if _, err := NewStore(nil, time.Second).SiteRequestLogs(t.Context(), "", "", "", math.MaxInt, 100); err == nil {
		t.Fatal("unbounded offset")
	}
}
