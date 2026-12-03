package bootstrap

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/gatework/swtele/adapter/sqlite"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/topology"
)

// HasArchivedBatch also recognizes a published batch after its file copy rotates.
func (r *Resources) HasArchivedBatch(ctx context.Context) (bool, error) {
	p, err := sqlite.BatchAt(ctx, r.database(), time.Time{})
	return p.ID != "", err
}

// RouteView reads the exact publication selected by the operator. Older file
// batches and unindexed archives remain usable via their complete model.
func (r *Resources) RouteView(ctx context.Context, id string, dest netip.Prefix, vrf string, sel *ledger.Selection) (*workflow.View, error) {
	if id == "" {
		var err error
		id, err = r.App.Ledgers.Latest(ctx)
		if errors.Is(err, ledger.ErrNoBatch) {
			p, err := sqlite.BatchAt(ctx, r.database(), time.Time{})
			if err != nil {
				return nil, err
			}
			id = p.ID
		} else if err != nil {
			return nil, err
		}
		if id == "" {
			return nil, ledger.ErrNoBatch
		}
	}
	l, m, indexed, err := sqlite.LoadRouteBatch(ctx, r.database(), sqlite.BatchPoint{ID: id, Detail: true}, dest, vrf, sel)
	if err != nil && !errors.Is(err, ledger.ErrNoBatch) {
		return nil, err
	}
	if indexed {
		return &workflow.View{Ledger: l, Manifest: m, Graph: topology.Build(l)}, nil
	}
	var v *workflow.View
	if sel == nil {
		v, err = r.App.Open(ctx, id, false)
	} else {
		v, err = r.App.OpenSelected(ctx, id, false, *sel)
	}
	if errors.Is(err, ledger.ErrNoBatch) {
		points, err := sqlite.BatchPoints(ctx, r.database())
		if err != nil {
			return nil, err
		}
		if p, archived := points[id]; archived {
			return r.Archive().view(ctx, archivePoint{BatchPoint: p})
		}
	}
	return v, err
}
