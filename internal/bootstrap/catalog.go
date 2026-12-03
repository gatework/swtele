package bootstrap

import (
	"context"
	"database/sql"
	"time"

	catalogstore "github.com/gatework/swtele/adapter/catalog"
	"github.com/gatework/swtele/adapter/sqlite"
	"github.com/gatework/swtele/catalog"
)

// CatalogObject describes an operator-maintained declaration.
type CatalogObject = catalogstore.Object

// Network replays declarations at an instant without initializing any database.
func (r *Resources) Network(ctx context.Context, at time.Time) (catalog.Snapshot, error) {
	var snap catalog.Snapshot
	err := sqlite.Read(ctx, r.database(), func(db *sql.DB) error {
		st, err := catalogstore.Open(ctx, db, false)
		if err != nil {
			return err
		}
		snap, err = st.Snapshot(ctx, at)
		return err
	})
	return snap, err
}

// EditNetwork atomically versions a scope or subnet in this environment.
func (r *Resources) EditNetwork(ctx context.Context, action, kind, id string, patch func(*CatalogObject), at time.Time) error {
	db, err := sqlite.OpenWriter(ctx, r.database())
	if err != nil {
		return err
	}
	defer db.Close()
	st, err := catalogstore.Open(ctx, db, true)
	if err != nil {
		return err
	}
	return st.Edit(ctx, action, kind, id, patch, at)
}
