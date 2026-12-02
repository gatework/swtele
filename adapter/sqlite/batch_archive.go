package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/gatework/swtele/internal/workflow"
)

// SelectBatch finds an exact batch, or the latest publication at or before the
// cutoff. A zero cutoff selects the latest publication. Retained metadata also
// reports batches whose detailed evidence has already expired.
func (h *History) SelectBatch(ctx context.Context, batch string, asOf time.Time) (workflow.HistoricalBatch, bool, error) {
	const fields = "SELECT batch,at,detail FROM hist_batch"
	const latest = " ORDER BY at DESC,batch DESC LIMIT 1"
	var row *sql.Row
	switch {
	case batch != "":
		row = h.db.QueryRowContext(ctx, fields+" WHERE batch=?", batch)
	case !asOf.IsZero():
		row = h.db.QueryRowContext(ctx, fields+" WHERE at<=?"+latest, asOf.UnixNano())
	default:
		row = h.db.QueryRowContext(ctx, fields+latest)
	}
	var b workflow.HistoricalBatch
	var at int64
	err := row.Scan(&b.Batch, &at, &b.Detail)
	if errors.Is(err, sql.ErrNoRows) {
		return b, false, nil
	}
	if err != nil {
		return b, false, storageError("select historical batch", err)
	}
	b.At = stamp(at)
	return b, true, nil
}
