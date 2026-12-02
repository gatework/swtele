package sqlite

import (
	"context"
	"database/sql"

	"fmt"
)

// ReadHistory opens the published generation without creating a database or migrating its schema.
func ReadHistory(ctx context.Context, root string, visit func(*History) error) error {
	visited := false
	return Read(ctx, root, func(db *sql.DB) error {
		var present bool
		if err := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='history_schema' AND type='table')").Scan(&present); err != nil {
			return storageError("check history schema", err)
		}
		if !present {
			if visited {
				return fmt.Errorf("%w: history schema disappeared during the read", ErrGenerationChanged)
			}
			return nil
		}
		if _, err := schemaVersion(ctx, db); err != nil {
			return err
		}
		visited = true
		return visit(&History{db: db})
	})
}

// BatchPoints lists detailed publications made by the asset index and the old archive,
// retaining expiry checkpoints even if the file ledger has already rotated.
func BatchPoints(ctx context.Context, root string) (map[string]BatchPoint, error) {
	result := map[string]BatchPoint{}
	err := Read(ctx, root, func(db *sql.DB) error {
		clear(result)
		tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			return storageError("begin batch catalog", err)
		}
		defer func() { _ = tx.Rollback() }()
		for _, tab := range []string{"ledger_history", "hist_batch"} {
			ok, err := hasTable(ctx, tx, tab)
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
			q := "SELECT batch,at,1 FROM ledger_history"
			if tab == "hist_batch" {
				q = "SELECT batch,at,detail FROM hist_batch"
			}
			rows, err := scanRows(ctx, tx, func(row *sql.Rows) (BatchPoint, error) {
				var p BatchPoint
				var at int64
				err := row.Scan(&p.ID, &at, &p.Detail)
				p.At = stamp(at)
				p.legacy = tab == "hist_batch"
				return p, storageError("decode batch point", err)
			}, q)
			if err != nil {
				return err
			}
			for _, p := range rows {
				if old, ok := result[p.ID]; ok && !old.At.Equal(p.At) {
					return fmt.Errorf("sqlite: conflicting publication time for %s", p.ID)
				}
				result[p.ID] = p
			}
		}
		return nil
	})
	return result, err
}

// PruneModels removes the second copy of expired detail in the current asset model store.
// Asset observations retain their independent lifetime.
func pruneModels(ctx context.Context, tx *sql.Tx, cutoff int64) error {
	ok, err := hasTable(ctx, tx, "ledger_history")
	if !ok || err != nil {
		return err
	}
	for _, q := range []string{
		"DELETE FROM ledger_member WHERE batch IN (SELECT batch FROM hist_batch WHERE detail=0 AND at<?)",
		"DELETE FROM ledger_history WHERE batch IN (SELECT batch FROM hist_batch WHERE detail=0 AND at<?)",
	} {
		if _, err := tx.ExecContext(ctx, q, cutoff); err != nil {
			return storageError("expire indexed model detail", err)
		}
	}
	_, err = tx.ExecContext(ctx, "DELETE FROM ledger_model WHERE NOT EXISTS (SELECT 1 FROM ledger_member m WHERE m.digest=ledger_model.digest)")
	return storageError("release orphaned models", err)
}
