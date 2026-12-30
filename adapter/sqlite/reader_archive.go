package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
)

// ReadHistory opens the published generation without creating a database or migrating its schema.
func ReadHistory(ctx context.Context, root string, visit func(*History) error) error {
	visited := false
	return Read(ctx, root, func(db *sql.DB) error {
		present, err := checkHistorySchema(ctx, db)
		if !present && visited {
			return fmt.Errorf("%w: history schema disappeared during the read", ErrGenerationChanged)
		}
		if err != nil || !present {
			return err
		}
		visited = true
		var clocks, clears, windows bool
		if err := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='hist_metric_clock'), EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='hist_counter_clear'), EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='hist_rate_window')").Scan(&clocks, &clears, &windows); err != nil {
			return storageError("inspect metric clocks", err)
		}
		return visit(&History{db: db, legacyMetrics: !clocks, legacyClears: !clears, legacyWindows: !windows})
	})
}

// BatchPoints includes the immutable publication digest even after detail expiry.
func BatchPoints(ctx context.Context, root string) (map[string]BatchPoint, error) {
	return SelectedBatchPoints(ctx, root, nil)
}

// SelectedBatchPoints seeks exact publication IDs. A nil selection reads all
// checkpoints. A non-nil empty selection never turns into a full archive scan.
func SelectedBatchPoints(ctx context.Context, root string, ids []string) (map[string]BatchPoint, error) {
	result := map[string]BatchPoint{}
	query := "SELECT batch,at,detail,digest FROM hist_batch"
	var args []any
	if ids != nil {
		if len(ids) == 0 {
			return result, storageError("select batch points", ctx.Err())
		}
		keys, err := json.Marshal(ids)
		if err != nil {
			return nil, storageError("encode selected ledger IDs", err)
		}
		query += " WHERE batch IN (SELECT value FROM json_each(?))"
		args = append(args, string(keys))
	}
	err := ReadHistory(ctx, root, func(h *History) error {
		clear(result)
		rows, err := scanRows(ctx, h.db, func(row *sql.Rows) (BatchPoint, error) {
			var p BatchPoint
			var at int64
			err := row.Scan(&p.ID, &at, &p.Detail, &p.Digest)
			p.At = stamp(at)
			return p, storageError("decode batch point", err)
		}, query, args...)
		if err != nil {
			return err
		}
		for _, p := range rows {
			if !p.Digest.Valid() {
				return fmt.Errorf("%w: batch %s has no digest", ErrBatchConflict, p.ID)
			}
			result[p.ID] = p
		}
		return nil
	})
	return result, err
}
