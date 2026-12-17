package initialization

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/labstack/echo/v5"

	"goveto-edge/internal/settings"
	"goveto-edge/internal/storage/gen/client"
)

func TestInitializationRequiresOperatorToken(t *testing.T) {
	for _, test := range []struct{ name, configured, supplied string }{
		{"missing", "operator-secret", ""},
		{"incorrect", "operator-secret", "attacker"},
		{"disabled", "", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			e := echo.New()
			e.POST("/", initialize(nil, nil, nil, nil, test.configured))
			request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"initialization_token":"`+test.supplied+`"}`))
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			e.ServeHTTP(response, request)
			if response.Code != http.StatusForbidden {
				t.Fatalf("status=%d, body=%s", response.Code, response.Body)
			}
		})
	}
}

type initTestCluster struct {
	id        string
	creatorID string
	name      string
}

type initTestDB struct {
	mu           sync.Mutex
	settings     map[string]string
	createdUsers    int
	clusters        []initTestCluster
	clusterPolicies int
	commitCount     int
}

type initTestDriver struct{ db *initTestDB }

func (d *initTestDriver) Open(string) (driver.Conn, error) {
	return &initTestConn{db: d.db}, nil
}

type initTestConnector struct{ driver *initTestDriver }

func (c initTestConnector) Connect(context.Context) (driver.Conn, error) {
	return c.driver.Open("")
}

func (c initTestConnector) Driver() driver.Driver { return c.driver }

type initTestConn struct {
	db              *initTestDB
	inTx            bool
	settings        map[string]string
	clusters        []initTestCluster
	clusterPolicies int
}

func (*initTestConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("prepared statements unsupported")
}

func (*initTestConn) Close() error { return nil }

func (c *initTestConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}

func (c *initTestConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	if c.inTx {
		return nil, errors.New("transaction already active")
	}
	c.db.mu.Lock()
	defer c.db.mu.Unlock()
	c.inTx = true
	c.settings = make(map[string]string, len(c.db.settings))
	for k, v := range c.db.settings {
		c.settings[k] = v
	}
	c.clusters = append([]initTestCluster(nil), c.db.clusters...)
	c.clusterPolicies = c.db.clusterPolicies
	return &initTestTx{conn: c}, nil
}

func (c *initTestConn) ExecContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
	if strings.Contains(query, "pg_advisory_xact_lock") {
		return driver.RowsAffected(1), nil
	}
	return nil, errors.New("unexpected exec: " + query)
}

func (c *initTestConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	switch {
	case strings.HasPrefix(query, "SELECT ") && strings.Contains(query, `FROM "dynamic_settings"`):
		key := args[0].Value.(string)
		source := c.db.settings
		if c.inTx {
			source = c.settings
		}
		value, found := source[key]
		if !found {
			return &initTestRows{columns: []string{"key", "value_json", "description", "updated_at"}}, nil
		}
		return &initTestRows{
			columns: []string{"key", "value_json", "description", "updated_at"},
			values:  [][]driver.Value{{key, []byte(value), "desc", time.Unix(1, 0).UTC()}},
		}, nil
	case strings.HasPrefix(query, `INSERT INTO "users"`):
		c.db.mu.Lock()
		c.db.createdUsers++
		c.db.mu.Unlock()
		now := time.Now().UTC()
		return &initTestRows{
			columns: []string{
				"id", "email", "password_hash", "name", "role", "status",
				"totp_secret", "totp_recovery_codes", "failed_login_attempts",
				"last_failed_login_at", "locked_until", "last_login_at",
				"password_changed_at", "created_at", "updated_at",
			},
			values: [][]driver.Value{{
				"admin-user-1", args[0].Value, args[1].Value, args[2].Value, args[3].Value, args[4].Value,
				nil, nil, int64(0), nil, nil, nil, nil, now, now,
			}},
		}, nil
	case strings.HasPrefix(query, `INSERT INTO "clusters"`):
		creatorID, _ := args[0].Value.(string)
		name, _ := args[1].Value.(string)
		now := time.Now().UTC()
		c.clusters = append(c.clusters, initTestCluster{id: "cluster-default-1", creatorID: creatorID, name: name})
		return &initTestRows{
			columns: []string{"id", "creator_id", "name", "primary_hostname", "created_at", "updated_at"},
			values:  [][]driver.Value{{"cluster-default-1", creatorID, name, nil, now, now}},
		}, nil
	case strings.HasPrefix(query, `INSERT INTO "cluster_policies"`):
		clusterID, _ := args[0].Value.(string)
		now := time.Now().UTC()
		c.clusterPolicies++
		return &initTestRows{
			columns: []string{"id", "cluster_id", "cache_json", "waf_json", "created_at", "updated_at"},
			values:  [][]driver.Value{{"cluster-policy-1", clusterID, args[1].Value, args[2].Value, now, now}},
		}, nil
	case strings.HasPrefix(query, `INSERT INTO "dynamic_settings"`):
		key := args[0].Value.(string)
		value := string(args[1].Value.([]byte))
		desc := args[2].Value.(string)
		updatedAt := args[3].Value.(time.Time)
		c.settings[key] = value
		return &initTestRows{
			columns: []string{"key", "value_json", "description", "updated_at"},
			values:  [][]driver.Value{{key, []byte(value), desc, updatedAt}},
		}, nil
	case strings.HasPrefix(query, `INSERT INTO "audit_logs"`):
		return &initTestRows{
			columns: []string{
				"id", "actor_id", "actor", "source_ip", "user_agent", "action", "resource", "resource_id",
				"before_json", "after_json", "request_id", "result", "failure_reason", "created_at",
			},
			values: [][]driver.Value{{
				"audit-1", nil, "system", "internal", "goveto-edge", "system_setting.update",
				"dynamic_setting", "setting", nil, nil, "req-1", "SUCCESS", nil, time.Now().UTC(),
			}},
		}, nil
	default:
		return nil, errors.New("unexpected query: " + query)
	}
}

type initTestTx struct{ conn *initTestConn }

func (tx *initTestTx) Commit() error {
	tx.conn.db.mu.Lock()
	defer tx.conn.db.mu.Unlock()
	tx.conn.db.settings = tx.conn.settings
	tx.conn.db.clusters = tx.conn.clusters
	tx.conn.db.clusterPolicies = tx.conn.clusterPolicies
	tx.conn.db.commitCount++
	tx.conn.inTx = false
	return nil
}

func (tx *initTestTx) Rollback() error {
	tx.conn.inTx = false
	return nil
}

type initTestRows struct {
	columns []string
	values  [][]driver.Value
	index   int
}

func (r *initTestRows) Columns() []string { return r.columns }
func (*initTestRows) Close() error        { return nil }
func (r *initTestRows) Next(dest []driver.Value) error {
	if r.index >= len(r.values) {
		return io.EOF
	}
	copy(dest, r.values[r.index])
	r.index++
	return nil
}

func TestInitializeCreatesDefaultCluster(t *testing.T) {
	mockDB := &initTestDB{settings: map[string]string{}}
	sqlDB := sql.OpenDB(initTestConnector{driver: &initTestDriver{db: mockDB}})
	sqlDB.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = sqlDB.Close() })

	orm := client.New(sqlDB)
	store := settings.New(orm, nil)

	e := echo.New()
	e.POST("/", initialize(orm, store, nil, nil, "operator-secret"))

	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{
		"initialization_token":"operator-secret",
		"email":"Admin@Example.Test",
		"name":"Admin",
		"password":"long-test-password",
		"agent_gateway_public_address":"gateway.example.test:8443"
	}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status=%d, body=%s", rec.Code, rec.Body)
	}
	if mockDB.commitCount != 1 {
		t.Fatalf("commitCount=%d, want 1", mockDB.commitCount)
	}
	if len(mockDB.clusters) != 1 {
		t.Fatalf("clusters=%d, want 1", len(mockDB.clusters))
	}
	if mockDB.clusters[0].name != defaultClusterName {
		t.Fatalf("cluster name=%q, want %q", mockDB.clusters[0].name, defaultClusterName)
	}
	if mockDB.clusters[0].creatorID != "admin-user-1" {
		t.Fatalf("cluster creatorID=%q, want %q", mockDB.clusters[0].creatorID, "admin-user-1")
	}
	if mockDB.clusterPolicies != 1 {
		t.Fatalf("clusterPolicies=%d, want 1", mockDB.clusterPolicies)
	}
	if mockDB.settings[settings.InstanceInitializedKey] != "true" {
		t.Fatalf("initialized setting=%q, want true", mockDB.settings[settings.InstanceInitializedKey])
	}
}
