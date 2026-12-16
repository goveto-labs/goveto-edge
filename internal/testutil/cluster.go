package testutil

import (
	"testing"

	"goveto-edge/internal/storage/gen/client"
	"goveto-edge/internal/storage/gen/query"
)

func Cluster(t *testing.T, db *client.Client) string {
	t.Helper()
	ctx := t.Context()
	user, err := db.User.Create().Set(query.User.Email.Set("owner@example.test"), query.User.Name.Set("owner"), query.User.PasswordHash.Set("x")).Do(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cluster, err := db.Cluster.Create().Set(query.Cluster.Name.Set("test"), query.Cluster.CreatorId.Set(user.Id)).Do(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return cluster.Id
}
