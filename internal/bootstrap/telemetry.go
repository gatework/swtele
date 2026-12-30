package bootstrap

import (
	"context"
	"errors"
	"net/netip"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/sqlite"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
)

// OpenTelemetry reads a published observation. A named batch can outlive
// its files in the archive. Missing or expired pins never select another batch.
func (r *Resources) OpenTelemetry(ctx context.Context, batch string) (*workflow.View, error) {
	v, err := r.App.Open(ctx, batch, false)
	if err == nil {
		return v, nil
	}
	return r.telemetryFallback(ctx, batch, err)
}

// OpenTelemetryTarget limits file reads to one device for a known address
// or key. Names and rotated batches require a full view. The caller must
// still verify the requested device identity before publishing any rows.
func (r *Resources) OpenTelemetryTarget(ctx context.Context, batch, host, key string) (*workflow.View, error) {
	if host == "" {
		m, err := r.App.Ledgers.Manifest(ctx, batch)
		if err != nil {
			return r.telemetryFallback(ctx, batch, err)
		}
		for h, entry := range m.Index {
			if swtele.ObservationKey(entry.Identity) == key {
				host = h
				break
			}
		}
		if host == "" {
			return nil, ledger.ErrNoDevice
		}
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return r.OpenTelemetry(ctx, batch)
	}
	v, err := r.App.OpenSelected(ctx, batch, false, ledger.Selection{Hosts: map[string]bool{ip.Unmap().String(): true}})
	if err != nil {
		return r.telemetryFallback(ctx, batch, err)
	}
	return v, nil
}

// Replay only the exact requested publication after file rotation.
// A damaged file, permission failure or cancellation must remain visible.
func (r *Resources) telemetryFallback(ctx context.Context, batch string, fileErr error) (*workflow.View, error) {
	if batch == "" || !errors.Is(fileErr, ledger.ErrNoBatch) && !errors.Is(fileErr, ledger.ErrRebuildRequired) {
		return nil, fileErr
	}
	points, err := sqlite.SelectedBatchPoints(ctx, r.database(), []string{batch})
	if err != nil {
		return nil, err
	}
	p, indexed := points[batch]
	if !indexed {
		return nil, fileErr
	}
	return r.Archive().view(ctx, archivePoint{BatchPoint: p})
}
