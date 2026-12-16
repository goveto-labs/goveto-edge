package analytics

import (
	"context"
	"encoding/base64"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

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
	s.StartLogServer(ctx, cfg, cipher, 4, 7)
	defer s.Close()
	check(s.UpdateLogServer(ctx, cfg, cipher, remote))
	if !s.LogServerStatus().Active {
		t.Fatal("external inactive")
	}
	var saved logServerSetting
	_, err = cfg.Get(ctx, logServerKey, &saved)
	check(err)
	if saved.Secret == "" || strings.Contains(saved.Secret, remote) {
		t.Fatal("expected encrypted setting")
	}
	if err = s.UpdateLogServer(ctx, cfg, cipher, "invalid"); err == nil || !s.LogServerStatus().Active {
		t.Fatal("invalid replacement changed active server")
	}
	unreachable, err := url.Parse(remote)
	check(err)
	unreachable.Host = "127.0.0.1:1"
	unreachable.User = url.UserPassword("test", "password-marker")
	if err = s.UpdateLogServer(ctx, cfg, cipher, unreachable.String()); err == nil || strings.Contains(err.Error(), "password-marker") || !s.LogServerStatus().Active {
		t.Fatal("failed connection exposed credentials or disabled working server")
	}
	event := WebRequestLog{
		EventTime: time.Now(), ClusterID: uuid.NewString(), NodeID: uuid.NewString(),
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
	verify(s, 1)
	verify(original, 0)
	s.logDB().Close()
	write(2)
	verify(original, 1)
	if s.LogServerStatus().Active {
		t.Fatal("failed to fall back")
	}
	s.external.refresh(ctx, cfg, cipher)
	write(3)
	verify(s, 2)
	newKey := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("a", 32)))
	ring, err := node.NewCredentialCipherKeyring(newKey, oldKey)
	check(err)
	check(RewrapLogServer(ctx, cfg, ring))
	current, err := node.NewCredentialCipher(newKey)
	check(err)
	replica := NewStore(pool, 0)
	replica.StartLogServer(ctx, cfg, current, 4, 7)
	defer replica.Close()
	verify(replica, 2)
	check(s.UpdateLogServer(ctx, cfg, cipher, ""))
	replica.external.refresh(ctx, cfg, current)
	if replica.LogServerStatus().Configured {
		t.Fatal("replica did not switch back")
	}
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
