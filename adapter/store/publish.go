package store

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"time"

	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/evidence"
	nstore "github.com/gatework/netops/store"
	"github.com/gatework/netops/store/snapshot"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/metrics"
)

// ErrBatchChanged means another writer published after the caller chose its base.
var ErrBatchChanged = errors.New("store: latest batch changed")

func (s *Store) latestOrEmpty(ctx context.Context) (string, error) {
	batch, err := s.Latest(ctx)
	if errors.Is(err, ErrNoBatch) {
		return "", nil
	}
	return batch, err
}

// Publish writes the batch against expectedLatest. For a derived batch,
// the parent is read under the same lock used by writers and retention.
// The manifest and LATEST are the final two atomic writes.
func (s *Store) Publish(ctx context.Context, expectedLatest string, m ledger.Manifest, devs []*swtele.Device, inputs []capture.Capture) (ledger.Manifest, error) {
	lock, err := s.root.Lock(ctx, "ledger", 30*time.Second)
	if err != nil {
		return ledger.Manifest{}, fmt.Errorf("store: %w", err)
	}
	defer func() { _ = lock.Close() }()
	latest, err := s.latestOrEmpty(ctx)
	if err != nil {
		return ledger.Manifest{}, err
	}
	if latest != expectedLatest {
		return ledger.Manifest{}, ErrBatchChanged
	}
	var parent ledger.Manifest
	if m.Parent != "" {
		if parent, err = s.Manifest(ctx, m.Parent); err != nil {
			return ledger.Manifest{}, err
		}
	}
	lroot, err := s.root.Path("ledger")
	if err != nil {
		return ledger.Manifest{}, fmt.Errorf("store: %w", err)
	}
	b, err := nstore.NewBatch(lroot, m.At)
	if err != nil {
		return ledger.Manifest{}, fmt.Errorf("store: %w", err)
	}
	m.Batch, m.Schema, m.At = filepath.Base(b.Root()), swtele.Schema, m.At.UTC()
	if err := s.writeBatch(ctx, b, &m, parent, devs, inputs); err != nil {
		removeErr := s.root.Remove("ledger/" + m.Batch)
		return ledger.Manifest{}, fmt.Errorf("store: %w", errors.Join(err, removeErr))
	}
	return m, nil
}

func (s *Store) writeBatch(ctx context.Context, b *nstore.Store, m *ledger.Manifest, parent ledger.Manifest, devs []*swtele.Device, inputs []capture.Capture) error {
	changed := make(map[string]bool, len(devs))
	for _, d := range devs {
		host := d.Identity.Mgmt.String()
		if _, err := b.WriteJSON(ctx, "devices/"+host+".json", d); err != nil {
			return err
		}
		changed[host] = true
	}
	m.Devices = slices.Sorted(maps.Keys(changed))
	if m.Refreshed != nil {
		m.Refreshed = &ledger.Refreshed{Hosts: slices.Clone(m.Devices), Dims: sortedUnique(m.Refreshed.Dims), Failed: sortedUnique(m.Failed)}
	}
	if err := s.inherit(b, m, parent, changed); err != nil {
		return err
	}
	var snap metrics.Snapshot
	if parent.Batch != "" {
		var err error
		if snap, err = s.derivedMetrics(ctx, parent.Batch, m.Batch, m.At, devs, m.Refreshed); err != nil {
			return err
		}
	} else {
		snap = metrics.From(m.Batch, m.At, devs)
	}
	if _, err := b.WriteJSON(ctx, "metrics.json", snap); err != nil {
		return err
	}
	if err := s.saveInputs(ctx, inputs); err != nil {
		return err
	}
	if _, err := b.WriteJSON(ctx, "manifest.json", m); err != nil {
		return err
	}
	_, err := s.root.Write(ctx, "ledger/LATEST", []byte(m.Batch+"\n"))
	return err
}

func (s *Store) inherit(b *nstore.Store, m *ledger.Manifest, parent ledger.Manifest, changed map[string]bool) error {
	m.Failed = sortedUnique(slices.DeleteFunc(slices.Concat(parent.Failed, m.Failed), func(h string) bool { return changed[h] }))
	m.Inputs = maps.Clone(m.Inputs)
	if m.Inputs == nil {
		m.Inputs = map[string]evidence.Digest{}
	}
	for _, host := range parent.Devices {
		if changed[host] {
			continue
		}
		rel := "devices/" + host + ".json"
		from, err := s.root.Path("ledger/" + parent.Batch + "/" + rel)
		if err != nil {
			return err
		}
		to, err := b.Path(rel)
		if err != nil {
			return err
		}
		if err := linkOrCopy(from, to); err != nil {
			return err
		}
		m.Devices = append(m.Devices, host)
		if digest := parent.Inputs[host]; digest != "" {
			m.Inputs[host] = digest
		}
	}
	slices.Sort(m.Devices)
	return nil
}

func sortedUnique[T ~string](values []T) []T {
	out := slices.Clone(values)
	slices.Sort(out)
	return slices.Compact(out)
}

// saveInputs caches only accepted online inputs. The batch lock keeps a
// concurrent stale publisher from overwriting the winning writer's input.
func (s *Store) saveInputs(ctx context.Context, inputs []capture.Capture) error {
	if len(inputs) == 0 {
		return nil
	}
	raw, err := snapshot.Open(filepath.Join(s.Root(), "raw"))
	if err != nil {
		return err
	}
	for _, c := range inputs {
		if err := raw.Save(ctx, c); err != nil {
			return err
		}
	}
	return nil
}
