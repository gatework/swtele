package bootstrap

import (
	"context"
	"database/sql"
	"net/netip"
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/observations"
	"github.com/gatework/swtele/adapter/sqlite"
	"github.com/gatework/swtele/overlay"
)

// FindObservation returns IP facts published in the exact selected batch.
func (r *Resources) FindObservation(ctx context.Context, batch string, ip netip.Addr, scope overlay.Scope, skew time.Duration) (result overlay.Result, err error) {
	err = sqlite.Read(ctx, r.Data, func(db *sql.DB) error {
		var e error
		result, e = observations.FindBatch(ctx, db, batch, ip, scope, skew)
		return e
	})
	return result, err
}

// FindMACObservation returns MAC facts published in the exact selected batch.
func (r *Resources) FindMACObservation(ctx context.Context, batch string, mac swtele.MAC, scope overlay.Scope, skew time.Duration) (result overlay.Result, err error) {
	err = sqlite.Read(ctx, r.Data, func(db *sql.DB) error {
		var e error
		result, e = observations.FindMACBatch(ctx, db, batch, mac, scope, skew)
		return e
	})
	return result, err
}
