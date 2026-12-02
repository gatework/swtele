package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/evidence"
	nstore "github.com/gatework/netops/store"
	"github.com/gatework/netops/store/disk"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/metrics"
)

// ErrBatchChanged means another writer published after the caller chose its base.
var ErrBatchChanged = errors.New("store: latest batch changed")

func (s *Store) latestOrEmpty(ctx context.Context) (string, error) {
	batch, err := s.readLatest(ctx)
	if errors.Is(err, ErrNoBatch) {
		return "", nil
	}
	return batch, err
}

// Publish writes the batch against expectedLatest. For a derived batch,
// the parent is read under the same lock used by writers and retention.
// The manifest and LATEST are the final two atomic writes.
func (s *Store) Publish(ctx context.Context, expectedLatest string, m ledger.Manifest, devs []*swtele.Device, inputs []capture.Capture) (ledger.Manifest, error) {
	lock, err := s.lockPublished(ctx)
	if err != nil {
		return ledger.Manifest{}, err
	}
	defer lock.Close()
	latest, err := s.latestOrEmpty(ctx)
	if err != nil {
		return ledger.Manifest{}, err
	}
	if latest != expectedLatest {
		return ledger.Manifest{}, ErrBatchChanged
	}
	var parent ledger.Manifest
	if m.Parent != "" {
		if parent, err = s.readManifest(ctx, m.Parent); err != nil {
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
	err = s.writeBatch(ctx, b, &m, parent, devs, inputs)
	if err == nil {
		receipt, writeErr := s.root.Write(ctx, "ledger/LATEST", []byte(m.Batch+"\n"))
		if receipt.Committed && writeErr != nil {
			// A visible pointer may still need directory synchronization. Keep
			// its batch and journal so recovery can finish the durable commit.
			return m, fmt.Errorf("store: publish latest: %w", writeErr)
		}
		err = writeErr
	}
	if err != nil {
		cleanup := s.recoverInputsLocked(context.WithoutCancel(ctx))
		if cleanup == nil {
			cleanup = s.root.Remove("ledger/" + m.Batch)
		}
		return ledger.Manifest{}, fmt.Errorf("store: %w", errors.Join(err, cleanup))
	}
	if err := s.clearInputs(); err != nil {
		return m, fmt.Errorf("store: finish published batch: %w", err)
	}
	return m, nil
}

func (s *Store) writeBatch(ctx context.Context, b *nstore.Store, m *ledger.Manifest, parent ledger.Manifest, devs []*swtele.Device, inputs []capture.Capture) error {
	if err := s.beginPublication(ctx, m.Batch); err != nil {
		return err
	}
	changed := make(map[string]bool, len(devs))
	for _, d := range devs {
		host := d.Identity.Mgmt.String()
		if _, err := b.WriteJSON(ctx, "devices/"+host+".json", d); err != nil {
			return err
		}
		changed[host] = true
	}
	m.Devices = slices.Sorted(maps.Keys(changed))
	m.Receipts = slices.Clone(m.Receipts)
	for i, rc := range m.Receipts {
		if rc.Source == cache.SourceCollected && m.ReplayedFrom == "" {
			m.Receipts[i].Stored = changed[rc.Device.Mgmt.String()]
		}
	}
	if m.Refreshed != nil {
		m.Refreshed = &ledger.Refreshed{Hosts: slices.Clone(m.Devices), Dims: sortedUnique(m.Refreshed.Dims), Failed: sortedUnique(m.Failed)}
	}
	if err := s.inherit(ctx, b, m, parent, changed); err != nil {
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
	if err := s.installInputs(ctx, inputs); err != nil {
		return err
	}
	if len(m.Receipts) > 0 {
		body, err := json.Marshal(m.Receipts)
		if err != nil {
			return fmt.Errorf("store: encode receipts: %w", err)
		}
		if len(body) > deviceLimit {
			return errors.New("store: collection receipts exceed the batch limit")
		}
		if _, err := b.Write(ctx, "receipts.json", body); err != nil {
			return err
		}
		m.ReceiptDigest = evidence.DigestOf(body)
	}
	_, err := b.WriteJSON(ctx, "manifest.json", m)
	return err
}

func (s *Store) inherit(ctx context.Context, b *nstore.Store, m *ledger.Manifest, parent ledger.Manifest, changed map[string]bool) error {
	pending := slices.DeleteFunc(slices.Clone(parent.Failed), func(h string) bool { return changed[h] })
	m.Failed = sortedUnique(slices.Concat(pending, m.Failed))
	var legacy map[string]legacyObservation
	if parent.Batch != "" && parent.Schema < swtele.Schema {
		if err := s.readReceipts(ctx, parent.Batch, &parent); err != nil {
			return err
		}
		var err error
		if legacy, err = s.legacyAcquisition(ctx, parent); err != nil {
			return err
		}
	}
	m.Inputs = maps.Clone(m.Inputs)
	if m.Inputs == nil {
		m.Inputs = map[string]evidence.Digest{}
	}
	for _, host := range parent.Devices {
		if changed[host] {
			continue
		}
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("inherit device: %w", err)
		}
		rel := "devices/" + host + ".json"
		if obs, ok := legacy[host]; ok {
			// Older device files kept the acquisition only in receipts.json.
			// Materialize it once so this child survives pruning of its parent.
			var d swtele.Device
			if err := s.root.ReadJSON(ctx, "ledger/"+parent.Batch+"/"+rel, deviceLimit, &d); err != nil {
				return err
			}
			obs.apply(&d)
			if _, err := b.WriteJSON(ctx, rel, &d); err != nil {
				return err
			}
		} else if err := s.inheritFile(b, parent.Batch, rel); err != nil {
			return err
		}
		m.Devices = append(m.Devices, host)
		if digest := parent.Inputs[host]; digest != "" {
			m.Inputs[host] = digest
		}
	}
	slices.Sort(m.Devices)
	if len(m.Devices) > len(changed) {
		return disk.SyncDir(filepath.Join(b.Root(), "devices"))
	}
	return nil
}

func (s *Store) inheritFile(b *nstore.Store, parent, rel string) error {
	from, err := s.root.Path("ledger/" + parent + "/" + rel)
	if err != nil {
		return err
	}
	to, err := b.Path(rel)
	if err != nil {
		return err
	}
	return linkOrCopy(from, to)
}

func sortedUnique[T ~string](values []T) []T {
	out := slices.Clone(values)
	slices.Sort(out)
	return slices.Compact(out)
}
