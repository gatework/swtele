package store

import (
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"time"

	nstore "github.com/gatework/netops/v2/store"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/history"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/metrics"
)

// ErrNoMetrics identifies an absent metrics snapshot.
var ErrNoMetrics = errors.New("store: batch has no current metrics snapshot")

const metricsLimit = 64 << 20

// MetricsWindow reads the last n snapshots ending at batch. Coverage reflects
// what each round sampled, not every field carried by the device model.
// Use Metrics or MetricsFor to inspect the original snapshot.
func (s *Store) MetricsWindow(ctx context.Context, batch string, n int, hosts map[string]bool) ([]metrics.Snapshot, error) {
	w, err := s.SelectedMetricsWindow(ctx, batch, n, ledger.Selection{Hosts: hosts})
	return w.Snapshots, err
}

// SelectedMetricsWindow holds the publication lock across the window. It uses
// each round's receipts, and retains excluded samples for deduplication before
// applying selectors against the identity recorded at observation time.
func (s *Store) SelectedMetricsWindow(ctx context.Context, batch string, n int, selection ledger.Selection) (metrics.Window, error) {
	if n < 1 {
		return metrics.Window{}, errors.New("store: batch count must be positive")
	}
	lock, err := s.lockPublished(ctx)
	if err != nil {
		return metrics.Window{}, err
	}
	defer lock.Close()
	names, latest, err := s.committedBatches(ctx, "", allBatches)
	if err != nil {
		return metrics.Window{}, err
	}
	if batch == "" {
		batch = latest
	}
	end := slices.Index(names, batch)
	if end < 0 {
		return metrics.Window{}, fmt.Errorf("%w: %s", ErrNoBatch, batch)
	}
	out := metrics.Window{Snapshots: make([]metrics.Snapshot, 0, min(n, end+1))}
	if len(selection.Selectors) != 0 {
		out.Excluded = make(map[string]map[string]bool)
	}
	for _, name := range names[max(0, end+1-n) : end+1] {
		mf, err := s.readManifest(ctx, name)
		if err != nil {
			return metrics.Window{}, err
		}
		if err := s.readReceipts(ctx, name, &mf); err != nil {
			return metrics.Window{}, err
		}
		m, err := s.metricsForLocked(ctx, mf, selection.Hosts)
		if err != nil {
			return metrics.Window{}, err
		}
		m = history.ObservedMetrics(mf, m)
		out.Snapshots = append(out.Snapshots, m)
		if len(selection.Selectors) != 0 {
			out.Excluded[name] = excludedSamples(mf, m, selection)
		}
	}
	return out, nil
}

func excludedSamples(mf ledger.Manifest, snap metrics.Snapshot, selection ledger.Selection) map[string]bool {
	selected := mf.SelectedHosts(selection)
	var excluded map[string]bool
	for host := range snap.Devices {
		if !selected[host] {
			if excluded == nil {
				excluded = make(map[string]bool)
			}
			excluded[host] = true
		}
	}
	return excluded
}

// Metrics reads a current batch's metrics, rebuilding a missing sidecar from its ledger.
func (s *Store) Metrics(ctx context.Context, batch string) (metrics.Snapshot, error) {
	return s.MetricsFor(ctx, batch, nil)
}

func (s *Store) metricsLocked(ctx context.Context, mf ledger.Manifest) (metrics.Snapshot, error) {
	m, err := s.readMetrics(ctx, mf, nil)
	if !errors.Is(err, ErrNoMetrics) {
		return m, err
	}
	m, err = s.rebuildMetrics(ctx, mf.Batch)
	if err != nil {
		return metrics.Snapshot{}, err
	}
	if s.readOnly {
		return m, nil
	}
	return m, s.writeMetrics(ctx, m)
}

func (s *Store) readMetrics(ctx context.Context, mf ledger.Manifest, hosts map[string]bool) (metrics.Snapshot, error) {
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
	opts := []jsonv2.Options{json.DefaultOptionsV1(), jsonv2.RejectUnknownMembers(true)}
	if hosts != nil {
		opts = append(opts, selectedPorts(ctx, hosts))
	}
	if err := jsonv2.Unmarshal(body, &m, opts...); err != nil {
		return metrics.Snapshot{}, fmt.Errorf("store: decode metrics of %s: %w", batch, err)
	}
	if err := validateMetrics(m, mf, true); err != nil {
		return metrics.Snapshot{}, err
	}
	if hosts != nil {
		maps.DeleteFunc(m.Devices, func(h string, _ metrics.Device) bool { return !hosts[h] })
	}
	return m, nil
}

// The fallback still verifies every member and sample-time envelope. Skip
// allocating individual ports outside the selection, just as the offset
// index does. The decoder validates JSON syntax even for skipped subtrees.
func selectedPorts(ctx context.Context, hosts map[string]bool) jsonv2.Options {
	u := jsonv2.UnmarshalFromFunc(func(dec *jsontext.Decoder, _ *map[string]metrics.Port) error {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("store: decode metric ports: %w", err)
		}
		// At /devices/<management address>/ports.
		if hosts[dec.StackPointer().Parent().LastToken()] || dec.PeekKind() != '{' {
			return errors.ErrUnsupported
		}
		return dec.SkipValue()
	})
	return jsonv2.WithUnmarshalers(u)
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
	base, err := s.readMetrics(ctx, parent, nil)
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
