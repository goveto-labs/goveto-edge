package storage

import (
	"database/sql"
	"errors"
)

// Optional converts a missing-row error (sql.ErrNoRows) from a single-row
// lookup into (nil, nil) while preserving all other database errors.
func Optional[T any](row *T, err error) (*T, error) {
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return row, err
}
