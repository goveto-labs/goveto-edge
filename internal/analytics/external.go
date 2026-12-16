package analytics

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	schema "goveto-edge/configs/analytics"
	"goveto-edge/internal/settings"
	"goveto-edge/internal/storage"
)

const defaultRawRetentionDays = 7
const logServerKey = "analytics.external_log_server"
const logServerScope = "settings:analytics.external_log_server"

type LogServerStatus struct {
	DefaultRetentionDays  int    `json:"default_retention_days"`
	ExternalRetentionDays int    `json:"external_retention_days"`
	Host                  string `json:"host"`
	Configured            bool   `json:"configured"`
	Active                bool   `json:"active"`
}

type LogServerTestResult struct {
	Host               string `json:"host"`
	ServerVersion      string `json:"server_version,omitempty"`
	TimescaleDBVersion string `json:"timescaledb_version,omitempty"`
	LatencyMS          int64  `json:"latency_ms"`
}

type logServerSetting struct {
	DefaultDays  int    `json:"default_retention_days,omitempty"`
	ExternalDays int    `json:"external_retention_days,omitempty"`
	Secret       string `json:"secret"`
}

type logServer struct {
	// Only writers contend on this gate. Status and test requests use mu,
	// which protects the short in-memory updates only.
	writer       sync.Mutex
	mu           sync.Mutex
	active       atomic.Pointer[pgxpool.Pool]
	secret, host string
	maxConns     int32
	defaultDays  int
	externalDays int
	cancel       context.CancelFunc
	done         chan struct{}
}

func (s *Store) logDB() *pgxpool.Pool {
	if pool := s.external.active.Load(); pool != nil {
		return pool
	}
	return s.db
}

func (s *Store) LogServerStatus() LogServerStatus {
	l := &s.external
	l.mu.Lock()
	defer l.mu.Unlock()
	return LogServerStatus{DefaultRetentionDays: l.defaultDays, ExternalRetentionDays: l.externalDays, Host: l.host, Configured: l.secret != "", Active: l.active.Load() != nil}
}

// Accept only a single TCP destination. In particular, never pass arbitrary
// pgx options (local file paths, service names or host overrides) to the driver.
func logServerURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	invalid := errors.New("expected a PostgreSQL URL with user, password, host and database")
	if err != nil || (u.Scheme != "postgresql" && u.Scheme != "postgres") ||
		u.Hostname() == "" || strings.ContainsAny(u.Hostname(), ",/\\%") ||
		u.User.Username() == "" || len(u.Path) < 2 || strings.Contains(u.Path[1:], "/") || u.Fragment != "" {
		return nil, invalid
	}
	if password, ok := u.User.Password(); !ok || password == "" {
		return nil, invalid
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(q) > 1 || (len(q) == 1 && len(q["sslmode"]) != 1) {
		return nil, errors.New("only sslmode is supported")
	}
	switch q.Get("sslmode") {
	case "":
		q.Set("sslmode", "verify-full")
	case "verify-full", "require", "disable":
	default:
		return nil, errors.New("unsupported sslmode")
	}
	u.RawQuery = q.Encode()
	return u, nil
}

func (l *logServer) open(ctx context.Context, u *url.URL, days int) (*pgxpool.Pool, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	connect, stop := context.WithTimeout(ctx, 5*time.Second)
	pool, err := storage.OpenExternalAnalytics(connect, u.String(), l.maxConns)
	stop()
	if err != nil {
		return nil, errors.New("cannot connect to external log server, check network, credentials and TLS")
	}
	if _, err = storage.InitAnalyticsSchema(ctx, pool, schema.FS); err == nil {
		err = configureRawRetention(ctx, pool, days)
	}
	if err != nil {
		pool.Close()
		return nil, errors.New("cannot initialize log database, check PostgreSQL 18, TimescaleDB 2.x, preload and schema permissions")
	}
	return pool, nil
}

// replace runs under writer. Drain the retired pool outside the status lock.
func (l *logServer) replace(secret, host string, pool *pgxpool.Pool) {
	l.mu.Lock()
	l.secret, l.host = secret, host
	previous := l.active.Swap(pool)
	l.mu.Unlock()
	if previous != nil {
		previous.Close()
	}
}

func (s *Store) TestLogServer(ctx context.Context, cipher settings.SecretCipher, raw string) (LogServerTestResult, error) {
	target := strings.TrimSpace(raw)
	if target == "" {
		l := &s.external
		l.mu.Lock()
		encrypted := l.secret
		l.mu.Unlock()
		if encrypted == "" {
			return LogServerTestResult{}, errors.New("provide a database URL or configure an external log server first")
		}
		if cipher == nil {
			return LogServerTestResult{}, errors.New("credential cipher unavailable")
		}
		decrypted, err := cipher.DecryptScoped(logServerScope, encrypted)
		if err != nil {
			return LogServerTestResult{}, errors.New("cannot decrypt configured log server credentials")
		}
		target = decrypted
	}

	u, err := logServerURL(target)
	if err != nil {
		return LogServerTestResult{}, err
	}

	start := time.Now()
	connectCtx, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()

	pool, err := storage.OpenExternalAnalytics(connectCtx, u.String(), 1)
	if err != nil {
		return LogServerTestResult{}, errors.New("cannot connect to external log server, check network, credentials and TLS")
	}
	defer pool.Close()

	var serverVersionNumRaw, serverVersion, installedTSDB, availableTSDB, preloaded string
	var canCreate bool
	queryErr := pool.QueryRow(connectCtx, `
		SELECT
			current_setting('server_version_num'),
			current_setting('server_version'),
			COALESCE((SELECT extversion FROM pg_extension WHERE extname = 'timescaledb'), ''),
			COALESCE((SELECT default_version FROM pg_available_extensions WHERE name = 'timescaledb'), ''),
			COALESCE(current_setting('shared_preload_libraries', true), ''),
			has_database_privilege(current_database(), 'CREATE')
	`).Scan(&serverVersionNumRaw, &serverVersion, &installedTSDB, &availableTSDB, &preloaded, &canCreate)
	if queryErr != nil {
		return LogServerTestResult{}, errors.New("connected to PostgreSQL, but failed to inspect server capabilities and permissions")
	}

	if verNum, err := strconv.Atoi(strings.TrimSpace(serverVersionNumRaw)); err == nil && verNum < 180000 {
		return LogServerTestResult{}, fmt.Errorf("PostgreSQL 18 or newer is required (connected to %s)", serverVersion)
	}

	tsdbVersion := installedTSDB
	if tsdbVersion == "" {
		if availableTSDB == "" {
			return LogServerTestResult{}, errors.New("TimescaleDB 2.x extension is not available on this PostgreSQL server")
		}
		if !strings.Contains(preloaded, "timescaledb") {
			return LogServerTestResult{}, fmt.Errorf("TimescaleDB %s is available, but timescaledb is missing from shared_preload_libraries", availableTSDB)
		}
		tsdbVersion = availableTSDB
	}
	if !canCreate {
		return LogServerTestResult{}, errors.New("database user lacks CREATE privilege on the target database")
	}

	return LogServerTestResult{
		Host:               u.Host,
		ServerVersion:      serverVersion,
		TimescaleDBVersion: tsdbVersion,
		LatencyMS:          max(time.Since(start).Milliseconds(), 1),
	}, nil
}

func readLogServerSettings(ctx context.Context, store *settings.Store) (logServerSetting, error) {
	saved := logServerSetting{DefaultDays: defaultRawRetentionDays, ExternalDays: defaultRawRetentionDays}
	if _, err := store.Get(ctx, logServerKey, &saved); err != nil {
		return saved, errors.New("cannot read log storage settings")
	}
	if err := validateRawRetention(saved.DefaultDays); err != nil {
		return saved, err
	}
	return saved, validateRawRetention(saved.ExternalDays)
}

func (saved logServerSetting) save(ctx context.Context, store *settings.Store) error {
	if err := store.Set(ctx, logServerKey, saved, "Access log databases and raw log retention"); err != nil {
		return errors.New("cannot save log storage settings")
	}
	return nil
}

func (s *Store) UpdateLogServer(ctx context.Context, store *settings.Store, cipher settings.SecretCipher, raw string, days *int) error {
	l := &s.external
	if !l.writer.TryLock() {
		return errors.New("log server update in progress, retry later")
	}
	defer l.writer.Unlock()
	saved, err := readLogServerSettings(ctx, store)
	if err != nil {
		return err
	}
	saved.Secret = ""
	if days != nil {
		if err := validateRawRetention(*days); err != nil {
			return err
		}
		saved.ExternalDays = *days
	}
	var pool *pgxpool.Pool
	var host string
	if raw != "" {
		u, err := logServerURL(raw)
		if err != nil {
			return err
		}
		host = u.Host
		saved.Secret, err = cipher.EncryptScoped(logServerScope, u.String())
		if err != nil {
			return errors.New("cannot encrypt log server credentials")
		}
		pool, err = l.open(ctx, u, saved.ExternalDays)
		if err != nil {
			return err
		}
	} else {
		saved.ExternalDays = defaultRawRetentionDays
	}
	if err := saved.save(ctx, store); err != nil {
		if pool != nil {
			pool.Close()
		}
		return err
	}
	l.mu.Lock()
	l.externalDays = saved.ExternalDays
	l.mu.Unlock()
	l.replace(saved.Secret, host, pool)
	return nil
}

// UpdateRawRetention changes one database without replacing its connection.
// Offline external servers receive their saved policy on reconnect.
func (s *Store) UpdateRawRetention(ctx context.Context, store *settings.Store, external bool, days int) error {
	if err := validateRawRetention(days); err != nil {
		return err
	}
	l := &s.external
	if !l.writer.TryLock() {
		return errors.New("log server update in progress, retry later")
	}
	defer l.writer.Unlock()
	saved, err := readLogServerSettings(ctx, store)
	if err != nil {
		return err
	}
	pool, previous := s.db, saved.DefaultDays
	if external {
		if saved.Secret == "" || saved.Secret != l.secret {
			return errors.New("external log server changed or missing, refresh and retry")
		}
		pool, previous = l.active.Load(), saved.ExternalDays
		saved.ExternalDays = days
	} else {
		saved.DefaultDays = days
	}
	if pool != nil && days != previous {
		if err := configureRawRetention(ctx, pool, days); err != nil {
			return errors.New("cannot update TimescaleDB retention policy")
		}
	}
	if err := saved.save(ctx, store); err != nil {
		if pool != nil && days != previous {
			rollback, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			defer cancel()
			if configureRawRetention(rollback, pool, previous) != nil {
				return errors.New("settings save failed and the previous retention policy could not be restored")
			}
		}
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if external {
		l.externalDays = days
	} else {
		l.defaultDays = days
	}
	return nil
}

func (s *Store) StartLogServer(ctx context.Context, store *settings.Store, cipher settings.SecretCipher, maxConns int32) error {
	l := &s.external
	l.maxConns = maxConns
	saved, err := readLogServerSettings(ctx, store)
	if err != nil {
		return err
	}
	if err = s.ConfigureRawRetention(ctx, saved.DefaultDays); err != nil {
		return err
	}
	l.defaultDays = saved.DefaultDays
	ctx, l.cancel = context.WithCancel(ctx)
	l.done = make(chan struct{})
	l.refresh(ctx, store, cipher)
	go func() {
		defer close(l.done)
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				l.refresh(ctx, store, cipher)
			}
		}
	}()
	return nil
}

func (l *logServer) refresh(ctx context.Context, store *settings.Store, cipher settings.SecretCipher) {
	if !l.writer.TryLock() {
		return
	}
	defer l.writer.Unlock()
	saved, err := readLogServerSettings(ctx, store)
	if err != nil {
		slog.Warn("cannot read external log server settings")
		return
	}
	// A peer applies the policy before publishing a change. The default
	// database is shared, so polling only needs to update the displayed value.
	l.mu.Lock()
	l.defaultDays = saved.DefaultDays
	previousDays := l.externalDays
	l.externalDays = saved.ExternalDays
	l.mu.Unlock()
	if saved.Secret == "" {
		l.replace("", "", nil)
		return
	}
	if pool := l.active.Load(); pool != nil && saved.Secret == l.secret {
		probe, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		if pool.Ping(probe) == nil {
			// The replica accepting a change may have been offline from this database.
			if previousDays != saved.ExternalDays {
				if err := configureRawRetention(ctx, pool, saved.ExternalDays); err != nil {
					l.mu.Lock()
					l.externalDays = previousDays
					l.mu.Unlock()
					slog.Warn("cannot apply external log retention, will retry")
				}
			}
			return
		}
		slog.Warn("external log server unavailable, switching to default analytics database")
		l.replace(saved.Secret, l.host, nil)
		return
	}
	raw, err := cipher.DecryptScoped(logServerScope, saved.Secret)
	if err != nil {
		l.replace(saved.Secret, "", nil)
		slog.Warn("cannot decrypt external log server settings")
		return
	}
	u, err := logServerURL(raw)
	if err != nil {
		l.replace(saved.Secret, "", nil)
		slog.Warn("invalid external log server settings")
		return
	}
	pool, err := l.open(ctx, u, saved.ExternalDays)
	if err != nil {
		slog.Warn("using default analytics database", "reason", err)
	}
	l.replace(saved.Secret, u.Host, pool)
}

func (l *logServer) close() {
	if l.cancel == nil {
		return
	}
	l.cancel()
	<-l.done
	l.writer.Lock()
	defer l.writer.Unlock()
	l.replace("", "", nil)
}

func RewrapLogServer(ctx context.Context, store *settings.Store, cipher settings.SecretRewrapper) error {
	var saved logServerSetting
	if _, err := store.Get(ctx, logServerKey, &saved); err != nil || saved.Secret == "" {
		return err
	}
	secret, changed, err := cipher.RewrapScoped(logServerScope, saved.Secret)
	if err != nil || !changed {
		return err
	}
	saved.Secret = secret
	return saved.save(ctx, store)
}
