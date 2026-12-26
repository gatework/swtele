package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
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
	return s.publish(ctx, expectedLatest, m, devs, func(ctx context.Context) error { return s.installInputs(ctx, inputs) })
}

func (s *Store) publish(ctx context.Context, expectedLatest string, m ledger.Manifest, devs []*swtele.Device, install func(context.Context) error) (ledger.Manifest, error) {
	if s.readOnly {
		return ledger.Manifest{}, os.ErrPermission
	}
	lock, err := s.lockPublished(ctx)
	if err != nil {
		return ledger.Manifest{}, err
	}
	defer lock.Close()
	_, latest, err := s.committedBatches(ctx, "")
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
	sequence, err := s.reserveBatchTime(ctx, m.At, latest)
	if err != nil {
		return ledger.Manifest{}, err
	}
	if err := s.preparePublication(); err != nil {
		return ledger.Manifest{}, fmt.Errorf("store: prepare publication: %w", err)
	}
	b, err := nstore.NewBatch(lroot, sequence)
	if err != nil {
		return ledger.Manifest{}, fmt.Errorf("store: %w", err)
	}
	m.Batch, m.Schema, m.At = filepath.Base(b.Root()), swtele.Schema, m.At.UTC()
	err = s.writeBatchWith(ctx, b, &m, parent, devs, install)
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

// reserveBatchTime runs under the publication lock. NewBatch uses whole seconds
// and checks only existing directories, whereas SQLite retains IDs indefinitely.
// Reserve before allocation. A crash can leave a gap but cannot release an ID.
// The logical clock affects names only, never the manifest or device timestamps.
func (s *Store) reserveBatchTime(ctx context.Context, at time.Time, latest string) (time.Time, error) {
	const path = "ledger/.sequence"
	var last time.Time
	body, err := s.root.Read(ctx, path, 128)
	if err == nil {
		if err := json.Unmarshal(body, &last); err != nil || last.IsZero() {
			return time.Time{}, errors.New("store: invalid batch sequence")
		}
	} else if !errors.Is(err, nstore.ErrNotFound) {
		return time.Time{}, fmt.Errorf("store: load batch sequence: %w", err)
	}
	if latest != "" {
		// An older installation or a restored ledger may only have LATEST.
		const layout = "2006-01-02_15-04-05"
		if !batchName.MatchString(latest) {
			return time.Time{}, fmt.Errorf("store: invalid latest batch %q", latest)
		}
		published, err := time.ParseInLocation(layout, latest[:len(layout)], time.FixedZone("UTC+8", 8*60*60))
		if err != nil {
			return time.Time{}, fmt.Errorf("store: read previous batch clock: %w", err)
		}
		if published.After(last) {
			last = published
		}
	}
	next := at.UTC().Truncate(time.Second)
	if !next.After(last) {
		next = last.UTC().Add(time.Second)
	}
	if _, err := s.root.WriteJSON(ctx, path, next); err != nil {
		return time.Time{}, fmt.Errorf("store: reserve batch sequence: %w", err)
	}
	return next, nil
}

func (s *Store) writeBatch(ctx context.Context, b *nstore.Store, m *ledger.Manifest, parent ledger.Manifest, devs []*swtele.Device, inputs []capture.Capture) error {
	return s.writeBatchWith(ctx, b, m, parent, devs, func(ctx context.Context) error { return s.installInputs(ctx, inputs) })
}

func (s *Store) writeBatchWith(ctx context.Context, b *nstore.Store, m *ledger.Manifest, parent ledger.Manifest, devs []*swtele.Device, install func(context.Context) error) error {
	if _, err := disk.WriteFile(ctx, filepath.Join(s.inputDir(), "batch"), []byte(m.Batch)); err != nil {
		return err
	}
	m.Index = maps.Clone(parent.Index)
	if m.Index == nil {
		m.Index = make(map[string]ledger.DeviceIndex, len(devs))
	}
	if m.Refreshed != nil {
		for _, host := range m.Refreshed.Retired {
			delete(m.Index, host)
		}
	}
	m.ForwardingDigests = make(map[string]evidence.Digest)
	m.DeviceDigests = make(map[string]evidence.Digest, len(devs))
	changed := make(map[string]bool, len(devs))
	for _, d := range devs {
		if d == nil {
			return errors.New("store: nil device in publication")
		}
		host := d.Identity.Mgmt.String()
		if !d.Identity.Mgmt.IsValid() || changed[host] {
			return fmt.Errorf("store: invalid or duplicate device address %q", host)
		}
		m.Index[host] = ledger.IndexDevice(d)
		if err := writeDevice(ctx, b, d, m); err != nil {
			return err
		}
		changed[host] = true
	}
	m.Devices = slices.Sorted(maps.Keys(changed))
	m.Receipts = slices.Clone(m.Receipts)
	for i, rc := range m.Receipts {
		if rc.Source == cache.SourceCollected || rc.Source == cache.SourceReused && changed[rc.Device.Mgmt.String()] {
			m.Receipts[i].Stored = changed[rc.Device.Mgmt.String()]
		}
	}
	if m.Refreshed != nil {
		m.Refreshed = &ledger.Refreshed{Hosts: slices.Clone(m.Devices), Retired: sortedUnique(m.Refreshed.Retired), Dims: sortedUnique(m.Refreshed.Dims), Failed: sortedUnique(m.Failed)}
		for _, host := range m.Refreshed.Retired {
			changed[host] = true
		}
	}
	if err := s.inherit(ctx, b, m, parent, changed); err != nil {
		return err
	}
	m.ResolvePeers()
	m.Totals = m.Count()
	var snap metrics.Snapshot
	if parent.Batch != "" {
		var err error
		if snap, err = s.derivedMetrics(ctx, parent, m.Batch, m.At, devs, m.Refreshed); err != nil {
			return err
		}
	} else {
		snap = metrics.From(m.Batch, m.At, devs)
	}
	if err := writeMetricFiles(ctx, b, "", snap); err != nil {
		return err
	}
	if err := install(ctx); err != nil {
		return err
	}
	return writeManifest(ctx, b, m)
}

func writeManifest(ctx context.Context, b *nstore.Store, m *ledger.Manifest) error {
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
	if err := writeExternal(ctx, b, m); err != nil {
		return err
	}
	body, err := json.Marshal(m)
	if err != nil {
		return fmt.Errorf("store: encode manifest: %w", err)
	}
	if len(body) > manifestLimit {
		return errors.New("store: device index exceeds manifest size limit")
	}
	_, err = b.Write(ctx, "manifest.json", body)
	return err
}

func (s *Store) inherit(ctx context.Context, b *nstore.Store, m *ledger.Manifest, parent ledger.Manifest, changed map[string]bool) error {
	pending := slices.DeleteFunc(slices.Clone(parent.Failed), func(h string) bool { return changed[h] })
	m.Failed = sortedUnique(slices.Concat(pending, m.Failed))
	m.Unavailable = maps.Clone(m.Unavailable)
	for _, h := range pending {
		if _, ok := m.Unavailable[h]; ok {
			continue
		}
		if id, ok := parent.Unavailable[h]; ok {
			if m.Unavailable == nil {
				m.Unavailable = map[string]device.Device{}
			}
			m.Unavailable[h] = id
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
		if err := s.inheritFile(b, parent.Batch, rel); err != nil {
			return err
		}
		m.Devices = append(m.Devices, host)
		m.DeviceDigests[host] = parent.DeviceDigests[host]
		if digest := parent.ForwardingDigests[host]; digest != "" {
			m.ForwardingDigests[host] = digest
		}
		if digest := parent.Inputs[host]; digest != "" {
			m.Inputs[host] = digest
		}
	}
	slices.Sort(m.Devices)
	if len(m.Devices) > 0 && parent.Batch != "" {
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

func writeDevice(ctx context.Context, b *nstore.Store, d *swtele.Device, m *ledger.Manifest) error {
	host := d.Identity.Mgmt.String()
	if len(d.L3.Forwarding) > 0 {
		digest, err := ledger.ForwardingDigest(d)
		if err != nil {
			return err
		}
		m.ForwardingDigests[host] = digest
	}
	body, err := ledger.MarshalDevice(d)
	if err != nil {
		return err
	}
	if len(body) > deviceLimit {
		return fmt.Errorf("store: device %s exceeds the batch device size limit", host)
	}
	m.DeviceDigests[host] = evidence.DigestOf(body)
	_, err = b.Write(ctx, "devices/"+host+".json", body)
	return err
}
