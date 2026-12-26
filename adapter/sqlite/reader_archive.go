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
		present, err := checkHistorySchema(ctx, db)
		if !present && visited {
			return fmt.Errorf("%w: history schema disappeared during the read", ErrGenerationChanged)
		}
		if err != nil || !present {
			return err
		}
		visited = true
		return visit(&History{db: db})
	})
}

// BatchPoints includes the immutable publication digest even after detail expiry.
func BatchPoints(ctx context.Context, root string) (map[string]BatchPoint, error) {
	result := map[string]BatchPoint{}
	err := ReadHistory(ctx, root, func(h *History) error {
		clear(result)
		rows, err := scanRows(ctx, h.db, func(row *sql.Rows) (BatchPoint, error) {
			var p BatchPoint
			var at int64
			err := row.Scan(&p.ID, &at, &p.Detail, &p.Digest)
			p.At = stamp(at)
			return p, storageError("decode batch point", err)
		}, "SELECT batch,at,detail,digest FROM hist_batch")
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
