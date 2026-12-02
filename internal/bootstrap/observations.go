package bootstrap

import (
	"context"
	"database/sql"
	"net/netip"
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/observations"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/overlay"
)

// FindObservation returns IP facts published in the exact selected batch.
func (r *Resources) FindObservation(ctx context.Context, m ledger.Manifest, ip netip.Addr, scope overlay.Scope, skew time.Duration) (result overlay.Result, err error) {
	err = r.ReadObservationBatch(ctx, m, func(db *sql.DB) error {
		var e error
		result, e = observations.FindBatch(ctx, db, m.Batch, ip, scope, skew)
		return e
	}, func(snaps []overlay.Snapshot) error {
		result = overlay.Locate(snaps, ip, scope, skew)
		return nil
	})
	return result, err
}

// FindMACObservation returns MAC facts published in the exact selected batch.
func (r *Resources) FindMACObservation(ctx context.Context, m ledger.Manifest, mac swtele.MAC, scope overlay.Scope, skew time.Duration) (result overlay.Result, err error) {
	err = r.ReadObservationBatch(ctx, m, func(db *sql.DB) error {
		var e error
		result, e = observations.FindMACBatch(ctx, db, m.Batch, mac, scope, skew)
		return e
	}, func(snaps []overlay.Snapshot) error {
		result = overlay.LocateMAC(snaps, mac, scope, skew)
		return nil
	})
	return result, err
}
