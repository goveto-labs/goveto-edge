package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"testing"
)

func TestOptional(t *testing.T) {
	t.Parallel()

	value := 42
	if got, err := Optional(&value, nil); err != nil || got != &value {
		t.Fatalf("Optional(value, nil) = (%v, %v), want (%v, nil)", got, err, &value)
	}
	if got, err := Optional[int](nil, nil); err != nil || got != nil {
		t.Fatalf("Optional(nil, nil) = (%v, %v), want (nil, nil)", got, err)
	}
	if got, err := Optional[int](nil, sql.ErrNoRows); err != nil || got != nil {
		t.Fatalf("Optional(nil, sql.ErrNoRows) = (%v, %v), want (nil, nil)", got, err)
	}
	wrapped := fmt.Errorf("User.FindUnique: %w", sql.ErrNoRows)
	if got, err := Optional[int](nil, wrapped); err != nil || got != nil {
		t.Fatalf("Optional(nil, wrapped ErrNoRows) = (%v, %v), want (nil, nil)", got, err)
	}
	if got, err := Optional(&value, wrapped); err != nil || got != nil {
		t.Fatalf("Optional(&value, wrapped ErrNoRows) = (%v, %v), want (nil, nil)", got, err)
	}
	if got, err := Optional[int](nil, context.DeadlineExceeded); !errors.Is(err, context.DeadlineExceeded) || got != nil {
		t.Fatalf("Optional(nil, DeadlineExceeded) = (%v, %v), want (nil, DeadlineExceeded)", got, err)
	}
}
