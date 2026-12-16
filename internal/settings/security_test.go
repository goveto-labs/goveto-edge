package settings

import (
	"errors"
	"testing"

	"goveto-edge/internal/testutil"
)

func TestRequireTOTPRejectsAutoCreation(t *testing.T) {
	store := New(testutil.Database(t), nil)
	ctx := t.Context()
	if err := store.Set(ctx, AuthProvidersKey, []AuthProviderConfig{{AutoCreateUsers: true}}, "providers"); err != nil {
		t.Fatal(err)
	}
	if err := store.SetRequireTOTP(ctx, true); !errors.Is(err, ErrTOTPWithAutoCreation) {
		t.Fatal(err)
	}
	if required, err := store.RequireTOTP(ctx); err != nil || required {
		t.Fatalf("required=%v err=%v", required, err)
	}
}
