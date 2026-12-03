// Package catalog persists time-versioned network declarations in SQLite.
package catalog

import (
	"context"
	"database/sql"
	_ "embed"
	"fmt"
	"time"
)

//go:embed schema.sql
var schema string

// Store shares the process database and does not own its lifetime.
type Store struct{ db *sql.DB }

// Open initializes the catalog schema atomically and returns a store.
func Open(ctx context.Context, db *sql.DB, write bool) (*Store, error) {
	s := &Store{db: db}
	// The last schema object and the tables it depends on are installed atomically.
	if db == nil {
		return &Store{}, nil
	}
	var ready bool
	if err := db.QueryRowContext(ctx, "SELECT count(*)=3 FROM sqlite_schema WHERE name IN ('catalog_objects','inventory_source_devices','inventory_known_address')").Scan(&ready); err != nil {
		return nil, fmt.Errorf("catalog: inspect schema: %w", err)
	}
	if ready {
		return s, nil
	}
	if !write {
		return s, nil
	}
	err := s.write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, schema)
		if err != nil {
			return fmt.Errorf("catalog: schema: %w", err)
		}
		return nil
	})
	return s, err
}

func (s *Store) write(ctx context.Context, fn func(*sql.Tx) error) error {
	return s.transaction(ctx, nil, fn)
}

func (s *Store) transaction(ctx context.Context, opts *sql.TxOptions, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, opts)
	if err != nil {
		return fmt.Errorf("catalog: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err = fn(tx); err != nil {
		return fmt.Errorf("catalog: %w", err)
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("catalog: commit: %w", err)
	}
	return nil
}

func instant(at time.Time) int64 {
	if at.IsZero() {
		return time.Now().UnixNano()
	}
	return at.UnixNano()
}

// InstallArchiveSchema installs this adapter's schema inside the caller's migration transaction.
func InstallArchiveSchema(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, schema); err != nil {
		return fmt.Errorf("install archive schema: %w", err)
	}
	return nil
}
