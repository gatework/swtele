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

// AddressObservations are the frozen facts loaded for the targets of one command.
type AddressObservations []overlay.Snapshot

// Locate applies the requested scope and time window to these frozen facts.
func (s AddressObservations) Locate(target string, scope overlay.Scope, skew time.Duration) overlay.Result {
	if ip, err := netip.ParseAddr(target); err == nil {
		return overlay.Locate(s, ip.Unmap(), scope, skew)
	}
	if mac, err := swtele.ParseMAC(target); err == nil && !mac.IsZero() && !mac.Multicast() {
		return overlay.LocateMAC(s, mac, scope, skew)
	}
	return overlay.Result{}
}

// TargetObservations reads the requested endpoint facts together and retains
// the verified sidecar fallback for incomplete database projections.
func (r *Resources) TargetObservations(ctx context.Context, m ledger.Manifest, targets []string) (AddressObservations, error) {
	var out []overlay.Snapshot
	err := r.ReadObservationBatch(ctx, m, func(db *sql.DB) error {
		var err error
		out, err = observations.BatchTargets(ctx, db, m.Batch, targets)
		return err
	}, func(snaps []overlay.Snapshot) error { out = snaps; return nil })
	if err != nil {
		return nil, err
	}
	if out == nil {
		return AddressObservations{}, nil
	}
	return out, nil
}
