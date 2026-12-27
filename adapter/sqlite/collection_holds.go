package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/gatework/netops/v2/store/environment"
)

// ExpiredLedgerHolds returns references with neither file nor detailed archive
// left. Unknown owners and interrupted publications may still need recovery.
func ExpiredLedgerHolds(ctx context.Context, db *sql.DB, files []string) ([]environment.Hold, error) {
	var available bool
	if err := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='private_collection_holds')").Scan(&available); err != nil || !available {
		return nil, storageError("inspect collection holds", err)
	}
	if files == nil {
		files = []string{}
	}
	keys, err := json.Marshal(files)
	if err != nil {
		return nil, storageError("encode retained ledger IDs", err)
	}
	const query = `SELECT h.collection_id,h.kind,h.owner FROM private_collection_holds h
	JOIN hist_batch b ON b.batch=h.owner
	WHERE h.kind='swtele_ledger' AND b.detail=0 AND b.manifest IS NULL AND b.receipts IS NULL
	AND b.batch NOT IN (SELECT value FROM json_each(?))`
	return scanRows(ctx, db, func(rows *sql.Rows) (environment.Hold, error) {
		var ref environment.Hold
		err := rows.Scan(&ref.CollectionID, &ref.Kind, &ref.Owner)
		return ref, storageError("read expired collection references", err)
	}, query, string(keys))
}
