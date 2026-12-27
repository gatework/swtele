package bootstrap

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/swtele/adapter/sqlite"
	"github.com/gatework/swtele/ledger"
)

// Assets includes retained file batches predating the SQLite index without writing during a query.
func (r *Resources) Assets(ctx context.Context, batch string, from, to time.Time, sel device.Selector) ([]ledger.AssetObservation, error) {
	rows, known, err := sqlite.ReadAssets(ctx, r.database(), batch, from, to, sel)
	if err != nil {
		return nil, err
	}
	batches := []string{batch}
	if batch == "" {
		batches, err = r.App.Ledgers.BatchesContext(ctx)
		if err != nil {
			return nil, err
		}
	}
	for _, id := range batches {
		if known[id] {
			continue
		}
		m, err := r.App.Ledgers.Manifest(ctx, id)
		if err != nil {
			return nil, err
		}
		if !from.IsZero() && m.At.Before(from) || !to.IsZero() && !m.At.Before(to) {
			continue
		}
		l, _, err := r.App.Ledgers.LoadSelected(ctx, id, ledger.Selection{Selectors: []device.Selector{sel}})
		if err != nil {
			return nil, err
		}
		rows = append(rows, ledger.AssetHistoryRows(m, l.Devices(), sel)...)
	}
	slices.SortStableFunc(rows, func(a, b ledger.AssetObservation) int {
		return cmp.Or(a.At.Compare(b.At), cmp.Compare(a.Batch, b.Batch), a.Device.Mgmt.Compare(b.Device.Mgmt))
	})
	return rows, nil
}
