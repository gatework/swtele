package sqlite

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/gatework/swtele/ledger"
)

// LoadBatchManifest reads a rotated publication's manifest and receipts without
// loading device models or forwarding tables.
func LoadBatchManifest(ctx context.Context, root string, p BatchPoint) (ledger.Manifest, error) {
	var m ledger.Manifest
	if !p.Detail {
		return m, fmt.Errorf("%w: detailed history expired for %s", ledger.ErrNoBatch, p.ID)
	}
	err := Read(ctx, root, func(db *sql.DB) error {
		return (&History{db: db}).transaction(ctx, true, func(tx *sql.Tx) error {
			var err error
			m, err = archivedManifest(ctx, tx, p)
			return err
		})
	})
	if err == nil && m.Batch == "" {
		return m, ledger.ErrNoBatch
	}
	return m, err
}
