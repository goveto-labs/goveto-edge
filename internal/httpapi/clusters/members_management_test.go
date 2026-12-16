package clusters

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/labstack/echo/v5"

	"goveto-edge/internal/httpapi/types"
	"goveto-edge/internal/storage/gen/client"
	"goveto-edge/internal/storage/gen/model"
)

func TestMemberResourcesIncludesCreatorAndAvoidsDuplicates(t *testing.T) {
	createdAt := time.Date(2026, time.August, 8, 12, 0, 0, 0, time.UTC)
	cluster := &model.Cluster{Id: "cluster", CreatorId: "creator", CreatedAt: createdAt, Creator: &model.User{Email: "creator@example.com", Name: "Creator", Status: model.UserStatusACTIVE}}
	members := []model.ClusterMember{
		{ClusterId: "cluster", UserId: "creator", Permission: model.ClusterPermissionVIEWER, CreatedAt: createdAt.Add(time.Minute), User: &model.User{Email: "creator@example.com"}},
		{ClusterId: "cluster", UserId: "operator", Permission: model.ClusterPermissionOPERATOR, CreatedAt: createdAt.Add(2 * time.Minute), User: &model.User{Email: "operator@example.com", Name: "Operator", Status: model.UserStatusACTIVE}},
	}

	result := memberResources(cluster, members)
	if len(result) != 2 {
		t.Fatalf("member count=%d, want 2: %#v", len(result), result)
	}
	if result[0].UserID != "creator" || result[0].Permission != model.ClusterPermissionOWNER {
		t.Fatalf("creator was not represented as owner: %#v", result[0])
	}
	if result[1].UserID != "operator" || result[1].Permission != model.ClusterPermissionOPERATOR {
		t.Fatalf("ordinary member changed unexpectedly: %#v", result[1])
	}
	if result[0].Email != "creator@example.com" || result[1].Email != "operator@example.com" {
		t.Fatalf("member user summaries missing: %#v", result)
	}
}

type membersMockDriver struct{}

func (membersMockDriver) Open(string) (driver.Conn, error) { return &membersMockConn{}, nil }

type membersMockConnector struct{}

func (membersMockConnector) Connect(context.Context) (driver.Conn, error) {
	return &membersMockConn{}, nil
}
func (membersMockConnector) Driver() driver.Driver { return membersMockDriver{} }

type membersMockConn struct{}

func (*membersMockConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("prepared statements unsupported")
}
func (*membersMockConn) Close() error              { return nil }
func (*membersMockConn) Begin() (driver.Tx, error) { return nil, errors.New("tx unsupported") }

func (*membersMockConn) QueryContext(_ context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	now := time.Date(2026, time.December, 16, 10, 0, 0, 0, time.UTC)
	switch {
	case strings.Contains(q, `FROM "clusters"`):
		return &membersMockRows{
			columns: []string{"id", "creator_id", "name", "primary_hostname", "created_at", "updated_at"},
			values: [][]driver.Value{{
				"cluster-1", "user-owner", "Default", nil, now, now,
			}},
		}, nil
	case strings.Contains(q, `FROM "cluster_members"`):
		if strings.HasPrefix(q, "UPDATE ") {
			return &membersMockRows{
				columns: []string{"cluster_id", "user_id", "permission", "created_at"},
				values:  [][]driver.Value{{"cluster-1", "user-op", string(model.ClusterPermissionVIEWER), now}},
			}, nil
		}
		if len(args) >= 2 {
			return &membersMockRows{
				columns: []string{"cluster_id", "user_id", "permission", "created_at"},
				values:  [][]driver.Value{{"cluster-1", "user-op", string(model.ClusterPermissionOPERATOR), now}},
			}, nil
		}
		return &membersMockRows{
			columns: []string{"cluster_id", "user_id", "permission", "created_at"},
			values: [][]driver.Value{
				{"cluster-1", "user-op", string(model.ClusterPermissionOPERATOR), now.Add(time.Minute)},
			},
		}, nil
	case strings.Contains(q, `FROM "users"`):
		var rows [][]driver.Value
		for _, arg := range args {
			switch arg.Value {
			case "user-owner":
				rows = append(rows, []driver.Value{
					"user-owner", "owner@example.com", "hash", "Owner Name", "ADMIN", "ACTIVE",
					nil, nil, int64(0), nil, nil, nil, nil, now, now,
				})
			case "user-op":
				rows = append(rows, []driver.Value{
					"user-op", "operator@example.com", "hash", "Operator Name", "OPERATOR", "ACTIVE",
					nil, nil, int64(0), nil, nil, nil, nil, now, now,
				})
			}
		}
		return &membersMockRows{
			columns: []string{
				"id", "email", "password_hash", "name", "role", "status",
				"totp_secret", "totp_recovery_codes", "failed_login_attempts",
				"last_failed_login_at", "locked_until", "last_login_at",
				"password_changed_at", "created_at", "updated_at",
			},
			values: rows,
		}, nil
	default:
		return nil, errors.New("unexpected query: " + q)
	}
}

type membersMockRows struct {
	columns []string
	values  [][]driver.Value
	index   int
}

func (r *membersMockRows) Columns() []string { return r.columns }
func (*membersMockRows) Close() error        { return nil }
func (r *membersMockRows) Next(dest []driver.Value) error {
	if r.index >= len(r.values) {
		return io.EOF
	}
	copy(dest, r.values[r.index])
	r.index++
	return nil
}

func newMembersMockClient(t *testing.T) *client.Client {
	t.Helper()
	sqlDB := sql.OpenDB(membersMockConnector{})
	t.Cleanup(func() { _ = sqlDB.Close() })
	return client.New(sqlDB)
}

func TestListMembersPopulatesCreatorAndMemberUserInfo(t *testing.T) {
	db := newMembersMockClient(t)
	e := echo.New()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/clusters/cluster-1/members", nil)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	c.SetPath("/api/v1/clusters/:cluster_id/members")
	c.SetPathValues(echo.PathValues{{Name: "cluster_id", Value: "cluster-1"}})

	if err := listMembers(db)(c); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body)
	}
	var payload struct {
		Data []types.ClusterMember `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Data) != 2 {
		t.Fatalf("len(data)=%d, want 2", len(payload.Data))
	}
	if payload.Data[0].Name != "Owner Name" || payload.Data[0].Email != "owner@example.com" || payload.Data[0].Status != model.UserStatusACTIVE {
		t.Fatalf("owner missing user fields: %#v", payload.Data[0])
	}
	if payload.Data[1].Name != "Operator Name" || payload.Data[1].Email != "operator@example.com" || payload.Data[1].Status != model.UserStatusACTIVE {
		t.Fatalf("member missing user fields: %#v", payload.Data[1])
	}
}

func TestUpdateMemberPopulatesUserInfo(t *testing.T) {
	db := newMembersMockClient(t)
	e := echo.New()
	req := httptest.NewRequest(http.MethodPut, "/api/v1/clusters/cluster-1/members/user-op", strings.NewReader(`{"permission":"VIEWER"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	c.SetPath("/api/v1/clusters/:cluster_id/members/:user_id")
	c.SetPathValues(echo.PathValues{{Name: "cluster_id", Value: "cluster-1"}, {Name: "user_id", Value: "user-op"}})

	if err := updateMember(db)(c); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body)
	}
	var payload struct {
		Data types.ClusterMember `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Data.Name != "Operator Name" || payload.Data.Email != "operator@example.com" || payload.Data.Permission != model.ClusterPermissionVIEWER {
		t.Fatalf("updated member missing user fields: %#v", payload.Data)
	}
}
