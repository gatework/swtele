package bootstrap

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/gatework/swtele/adapter/sqlite"
	"github.com/gatework/swtele/adapter/store"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/topology"
)

// HistoricalBatch selects by publication order, or by timestamp if at is set.
// Prefer the retained file for matching publications. Never substitute an older
// publication for expired detail.
func (r *Resources) HistoricalBatch(ctx context.Context, at time.Time) (*workflow.View, error) {
	best, err := sqlite.BatchAt(ctx, r.database(), at)
	if err != nil {
		return nil, err
	}
	ids, err := r.App.Ledgers.BatchesContext(ctx)
	if err != nil {
		return nil, err
	}
	file := false
	for _, id := range ids {
		m, err := r.App.Ledgers.Manifest(ctx, id)
		if err != nil {
			return nil, err
		}
		p := sqlite.BatchPoint{ID: id, At: m.At, Detail: true}
		if at.IsZero() {
			if p.ID < best.ID {
				continue
			}
		} else if m.At.After(at) || best.Newer(p) {
			continue
		}
		best, file = p, true
	}
	if best.ID == "" {
		return nil, ledger.ErrNoBatch
	}
	if file {
		return r.App.Open(ctx, best.ID, false)
	}
	l, m, err := sqlite.LoadBatch(ctx, r.database(), best)
	if err != nil {
		return nil, err
	}
	return &workflow.View{Ledger: l, Manifest: m, Graph: topology.Build(l)}, nil
}

// prunePublishedFiles uses the same index and retention lock as explicit maintenance.
// A crash between the file commit and the SQLite commit leaves a recoverable file batch.
func (r *Resources) prunePublishedFiles(ctx context.Context, keep int) (int, error) {
	if keep <= 0 {
		return 0, nil
	}
	st, ok := r.App.Ledgers.(*store.Store)
	if !ok {
		return 0, errors.New("bootstrap: automatic retention requires the file ledger")
	}
	ids, err := st.BatchesContext(ctx)
	if err != nil || len(ids) <= keep {
		return 0, err
	}
	var removed int
	err = r.writeArchive(ctx, func(h *sqlite.History, _ *sql.DB) error {
		// In steady state only the outgoing files need archive verification.
		// Any interrupted publication takes the full ordered recovery path.
		points, err := sqlite.SelectedBatchPoints(ctx, r.database(), ids)
		if err != nil {
			return err
		}
		files := make([]archivePoint, 0, len(ids))
		if len(points) == len(ids) {
			for _, id := range ids {
				files = append(files, archivePoint{BatchPoint: points[id], indexed: true, file: true})
			}
		} else {
			_, files, err = r.syncArchive(ctx, h, false)
			if err != nil {
				return err
			}
		}
		removed, err = pruneVerified(ctx, st, h, files, keep, false)
		return err
	})
	return removed, err
}
