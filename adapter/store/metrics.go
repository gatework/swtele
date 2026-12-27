package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"time"

	nstore "github.com/gatework/netops/v2/store"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/metrics"
)

// ErrNoMetrics identifies an absent metrics snapshot.
var ErrNoMetrics = errors.New("store: batch has no current metrics snapshot")

const metricsLimit = 64 << 20

// MetricsWindow reads the last n snapshots ending at batch. Pin LATEST and
// hold retention until every selected snapshot has been read or migrated.
func (s *Store) MetricsWindow(ctx context.Context, batch string, n int, hosts map[string]bool) ([]metrics.Snapshot, error) {
	if n < 1 {
		return nil, errors.New("store: batch count must be positive")
	}
	lock, err := s.lockPublished(ctx)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	if batch == "" {
		if batch, err = s.readLatest(ctx); err != nil {
			return nil, err
		}
	}
	names, err := s.batches()
	if err != nil {
		return nil, err
	}
	end := slices.Index(names, batch)
	if end < 0 {
		return nil, fmt.Errorf("%w: %s", ErrNoBatch, batch)
	}
	out := make([]metrics.Snapshot, 0, min(n, end+1))
	for _, name := range names[max(0, end+1-n) : end+1] {
		m, err := s.metricsForLocked(ctx, name, hosts)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, nil
}

// Metrics reads a current batch's metrics, rebuilding a missing sidecar from its ledger.
func (s *Store) Metrics(ctx context.Context, batch string) (metrics.Snapshot, error) {
	lock, err := s.lockPublished(ctx)
	if err != nil {
		return metrics.Snapshot{}, err
	}
	defer lock.Close()
	return s.metricsLocked(ctx, batch)
}

func (s *Store) metricsLocked(ctx context.Context, batch string) (metrics.Snapshot, error) {
	mf, err := s.readManifest(ctx, batch)
	if err != nil {
		return metrics.Snapshot{}, err
	}
	m, err := s.readMetrics(ctx, mf)
	if !errors.Is(err, ErrNoMetrics) {
		return m, err
	}
	m, err = s.rebuildMetrics(ctx, batch)
	if err != nil {
		return metrics.Snapshot{}, err
	}
	if s.readOnly {
		return m, nil
	}
	return m, s.writeMetrics(ctx, m)
}

func (s *Store) readMetrics(ctx context.Context, mf ledger.Manifest) (metrics.Snapshot, error) {
	batch := mf.Batch
	var m metrics.Snapshot
	body, err := s.root.Read(ctx, s.batchDir+"/"+batch+"/metrics.json", metricsLimit)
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
	case header.Schema != metrics.Schema:
		return m, fmt.Errorf("%w: metrics schema %d in %s", ledger.ErrRebuildRequired, header.Schema, batch)
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return m, fmt.Errorf("store: decode metrics of %s: %w", batch, err)
	}
	return m, validateMetrics(m, mf, true)
}

func validateMetrics(m metrics.Snapshot, mf ledger.Manifest, full bool) error {
	if m.Schema != metrics.Schema || m.Batch != mf.Batch || !m.At.Equal(mf.At) || m.Devices == nil || full && len(m.Devices) != len(mf.Devices) {
		return fmt.Errorf("store: metrics snapshot does not match manifest of %q", m.Batch)
	}
	for host, d := range m.Devices {
		member, ok := mf.Index[host]
		if !ok || d.ID != member.Identity.Normalize().ID || d.DeviceKey != swtele.ObservationKey(member.Identity) {
			return fmt.Errorf("store: inconsistent metrics identity for %s in %s", host, m.Batch)
		}
		if d.Collected == nil {
			return fmt.Errorf("store: missing metrics sample times in %s", m.Batch)
		}
	}
	return nil
}

func (s *Store) rebuildMetrics(ctx context.Context, batch string) (metrics.Snapshot, error) {
	l, m, err := s.loadBatch(ctx, batch, nil)
	if err != nil {
		return metrics.Snapshot{}, err
	}
	return metrics.From(batch, m.At, l.Devices()), nil
}

// SaveMetrics atomically updates the cache of an existing batch.
func (s *Store) SaveMetrics(ctx context.Context, m metrics.Snapshot) error {
	if s.readOnly {
		return fs.ErrPermission
	}
	lock, err := s.lockPublished(ctx)
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	defer lock.Close()
	mf, err := s.readManifest(ctx, m.Batch)
	if err != nil {
		return err
	}
	if err := validateMetrics(m, mf, true); err != nil {
		return err
	}
	return s.writeMetrics(ctx, m)
}

func (s *Store) writeMetrics(ctx context.Context, m metrics.Snapshot) error {
	return writeMetricFiles(ctx, s.root, s.batchDir+"/"+m.Batch+"/", m)
}

// derivedMetrics runs inside publication. A parent with an old cache can
// be read from its ledger without writing into the parent's directory.
func (s *Store) derivedMetrics(ctx context.Context, parent ledger.Manifest, name string, at time.Time, fresh []*swtele.Device, refresh *ledger.Refreshed) (metrics.Snapshot, error) {
	base, err := s.readMetrics(ctx, parent)
	if errors.Is(err, ErrNoMetrics) {
		base, err = s.rebuildMetrics(ctx, parent.Batch)
	}
	if err != nil {
		return metrics.Snapshot{}, err
	}
	updated := metrics.From(name, at, fresh)
	if refresh != nil {
		for _, host := range refresh.Retired {
			delete(base.Devices, host)
		}
	}
	maps.Copy(base.Devices, updated.Devices)
	base.Batch, base.At = name, at.UTC()
	return base, nil
}
