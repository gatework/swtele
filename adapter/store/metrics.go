package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/gatework/netops/evidence"
	nstore "github.com/gatework/netops/store"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/metrics"
)

// ErrNoMetrics identifies an absent or superseded metrics cache.
var ErrNoMetrics = errors.New("store: batch has no current metrics snapshot")

const metricsLimit = 64 << 20

// Metrics reads batch's metrics, rebuilding a missing or legacy snapshot
// from its own ledger. Cached snapshots are immutable apart from this migration.
func (s *Store) Metrics(ctx context.Context, batch string) (metrics.Snapshot, error) {
	m, err := s.readMetrics(ctx, batch)
	if !errors.Is(err, ErrNoMetrics) {
		return m, err
	}
	lock, err := s.root.Lock(ctx, "ledger", 30*time.Second)
	if err != nil {
		return metrics.Snapshot{}, fmt.Errorf("store: %w", err)
	}
	defer lock.Close()
	// Another reader may have filled the cache, or pruning removed its owner.
	m, err = s.readMetrics(ctx, batch)
	if !errors.Is(err, ErrNoMetrics) {
		return m, err
	}
	m, err = s.rebuildMetrics(ctx, batch)
	if err != nil {
		return metrics.Snapshot{}, err
	}
	return m, s.writeMetrics(ctx, m)
}

func (s *Store) readMetrics(ctx context.Context, batch string) (metrics.Snapshot, error) {
	var m metrics.Snapshot
	body, err := s.root.Read(ctx, "ledger/"+batch+"/metrics.json", metricsLimit)
	if errors.Is(err, nstore.ErrNotFound) {
		return m, fmt.Errorf("%w: %s", ErrNoMetrics, batch)
	}
	if err != nil {
		return m, fmt.Errorf("store: %w", err)
	}
	// Read the version before decoding its fields. Unmarshal also rejects
	// trailing data, so a corrupt cache is never replaced as a side effect.
	var header struct {
		Schema  int
		Batch   string
		At      time.Time
		Devices map[string]struct{}
	}
	if err := json.Unmarshal(body, &header); err != nil {
		return m, fmt.Errorf("store: decode metrics of %s: %w", batch, err)
	}
	switch {
	case header.Batch != batch:
		return m, fmt.Errorf("store: metrics batch %q does not match %q", header.Batch, batch)
	case header.At.IsZero() || header.Devices == nil:
		return m, fmt.Errorf("store: incomplete metrics envelope in %s", batch)
	case header.Schema == 1:
		return m, fmt.Errorf("%w: %s (schema 1)", ErrNoMetrics, batch)
	case header.Schema != metrics.Schema:
		return m, fmt.Errorf("store: unsupported metrics schema %d in %s", header.Schema, batch)
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return m, fmt.Errorf("store: decode metrics of %s: %w", batch, err)
	}
	return m, validateMetrics(m)
}

func validateMetrics(m metrics.Snapshot) error {
	if m.Schema != metrics.Schema || m.Batch == "" || m.At.IsZero() || m.Devices == nil {
		return fmt.Errorf("store: incomplete metrics snapshot for %q", m.Batch)
	}
	for host, d := range m.Devices {
		if host == "" || d.Collected == nil {
			return fmt.Errorf("store: missing metrics sample times in %s", m.Batch)
		}
	}
	return nil
}

func (s *Store) rebuildMetrics(ctx context.Context, batch string) (metrics.Snapshot, error) {
	l, m, err := s.Load(ctx, batch)
	if err != nil {
		return metrics.Snapshot{}, err
	}
	if m.Batch != batch || m.At.IsZero() || m.Schema != swtele.Schema {
		return metrics.Snapshot{}, fmt.Errorf("store: invalid manifest for metrics batch %q", batch)
	}
	devs := l.Devices()
	snap := metrics.From(batch, m.At, devs)
	keepRefreshTimes(snap, devs, m.Refreshed)
	return snap, nil
}

// keepRefreshTimes limits the device-time fallback on legacy selective
// refreshes to what was actually collected. Their parent may already be pruned.
func keepRefreshTimes(snap metrics.Snapshot, devs []*swtele.Device, refresh *ledger.Refreshed) {
	if refresh == nil || len(refresh.Dims) == 0 {
		return
	}
	for _, d := range devs {
		host := d.Identity.Mgmt.String()
		if len(d.Collected) == 0 && slices.Contains(refresh.Hosts, host) {
			maps.DeleteFunc(snap.Devices[host].Collected, func(dim evidence.Dimension, _ time.Time) bool {
				return !slices.Contains(refresh.Dims, dim)
			})
		}
	}
}

// SaveMetrics atomically updates the cache of an existing batch.
func (s *Store) SaveMetrics(ctx context.Context, m metrics.Snapshot) error {
	if err := validateMetrics(m); err != nil {
		return err
	}
	lock, err := s.root.Lock(ctx, "ledger", 30*time.Second)
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	defer lock.Close()
	mf, err := s.Manifest(ctx, m.Batch)
	if err != nil {
		return err
	}
	if mf.Batch != m.Batch || !mf.At.Equal(m.At) {
		return fmt.Errorf("store: metrics snapshot does not match manifest of %q", m.Batch)
	}
	return s.writeMetrics(ctx, m)
}

func (s *Store) writeMetrics(ctx context.Context, m metrics.Snapshot) error {
	if _, err := s.root.WriteJSON(ctx, "ledger/"+m.Batch+"/metrics.json", m); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	return nil
}

// derivedMetrics runs inside publication. A parent with an old cache can
// be read from its ledger without writing into the parent's directory.
func (s *Store) derivedMetrics(ctx context.Context, parent, name string, at time.Time, fresh []*swtele.Device, refresh *ledger.Refreshed) (metrics.Snapshot, error) {
	base, err := s.readMetrics(ctx, parent)
	if errors.Is(err, ErrNoMetrics) {
		base, err = s.rebuildMetrics(ctx, parent)
	}
	if err != nil {
		return metrics.Snapshot{}, err
	}
	updated := metrics.From(name, at, fresh)
	keepRefreshTimes(updated, fresh, refresh)
	maps.Copy(base.Devices, updated.Devices)
	base.Batch, base.At = name, at.UTC()
	return base, nil
}
