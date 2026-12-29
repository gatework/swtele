package store_test

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/store"
	"github.com/gatework/swtele/ledger"
)

func TestDerivedLocationPolicy(t *testing.T) {
	t.Parallel()
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	m := ledger.Manifest{At: at, TrunkLimit: 27, ObservationSkew: 5 * time.Minute}
	parent, err := s.Publish(t.Context(), "", m, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	child, err := s.SaveDerived(t.Context(), parent, at.Add(time.Minute), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if child.TrunkLimit != m.TrunkLimit || child.ObservationSkew != m.ObservationSkew {
		t.Fatalf("derived policy = %d, %s", child.TrunkLimit, child.ObservationSkew)
	}
}

func TestPublishRejectsNilDeviceWithoutAdvancingLatest(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	at := time.Unix(1700000000, 0).UTC()
	parent, err := s.Save(ctx, at, "first", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Save(ctx, at, "bad", []*swtele.Device{nil}, nil); err == nil {
		t.Fatal("published a nil device")
	}
	if latest, err := s.Latest(ctx); err != nil || latest != parent.Batch {
		t.Fatalf("latest after invalid device: %q, %v", latest, err)
	}
}

func TestMetricIndexHonorsExcludedHosts(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	at := time.Unix(1700000000, 0).UTC()
	const one, two = "192.0.2.1", "192.0.2.2"
	d := func(host string) *swtele.Device {
		return swtele.New(device.Device{Mgmt: netip.MustParseAddr(host)}, at)
	}
	m, err := s.Save(ctx, at, "test", []*swtele.Device{d(one), d(two)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	check := func() {
		t.Helper()
		got, err := s.MetricsFor(ctx, m.Batch, map[string]bool{one: true, two: false})
		if _, ok := got.Devices[one]; err != nil || len(got.Devices) != 1 || !ok {
			t.Errorf("expected only the included host, got %d: %v", len(got.Devices), err)
		}
	}
	check()
	if err := os.Remove(filepath.Join(s.Root(), "ledger", m.Batch, "metrics-index.json")); err != nil {
		t.Fatal(err)
	}
	check()
}

func TestPruneIgnoresUnrelatedDirectories(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Save(ctx, time.Unix(1700000000, 0), "test", nil, nil); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(s.Root(), "ledger", "00-backup")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "manifest.json")
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if n, err := s.Prune(ctx, 1); err != nil || n != 0 {
		t.Errorf("pruned %d unrelated directories: %v", n, err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
}

func TestBatchIDsSurviveRotationRestartAndClockRollback(t *testing.T) {
	t.Parallel()
	ctx, dir := t.Context(), t.TempDir()
	now := time.Date(2026, 1, 1, 1, 2, 3, 123, time.UTC)
	var previous string
	for i, at := range []time.Time{now, now, now, now.Add(-time.Hour)} {
		if i == 3 {
			// A restored file ledger may have lost its sequence file.
			if err := os.Remove(filepath.Join(dir, "ledger", ".sequence")); err != nil {
				t.Fatal(err)
			}
		}
		s, err := store.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		m, err := s.Save(ctx, at, "test", nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if m.Batch <= previous || !m.At.Equal(at) {
			t.Fatalf("previous %s, next %s, publication time %s, want %s", previous, m.Batch, m.At, at)
		}
		previous = m.Batch
		if _, err := s.Prune(ctx, 1); err != nil {
			t.Fatal(err)
		}
	}
	s, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Publish(ctx, "stale", ledger.Manifest{At: now}, nil, nil); !errors.Is(err, store.ErrBatchChanged) {
		t.Fatalf("stale publication was accepted: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ledger", ".sequence"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Save(ctx, now, "test", nil, nil); err == nil {
		t.Fatal("corrupted sequence did not stop publication")
	}
	if latest, err := s.Latest(ctx); err != nil || latest != previous {
		t.Fatalf("latest %q after interrupted reservation: %v", latest, err)
	}
}

func TestFailedPublishDoesNotReleaseReservation(t *testing.T) {
	t.Parallel()
	ctx, dir := t.Context(), t.TempDir()
	s, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Unix(1700000000, 0).UTC()
	d := swtele.New(device.Device{Mgmt: netip.MustParseAddr("192.0.2.1")}, at)
	if _, err := s.Save(ctx, at, "", []*swtele.Device{d, d}, nil); err == nil {
		t.Fatal("duplicate device did not interrupt publication")
	}
	s, err = store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	m, err := s.Save(ctx, at, "", []*swtele.Device{d}, nil)
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(filepath.Join(dir, "ledger", ".sequence"))
	if err != nil {
		t.Fatal(err)
	}
	var reserved time.Time
	if err := json.Unmarshal(body, &reserved); err != nil || !reserved.After(at) || !m.At.Equal(at) {
		t.Fatalf("reservation %v, published %v, error %v", reserved, m.At, err)
	}
}

func TestDamagedLatestCannotAdvanceSequenceOrPrunePublishedFiles(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"missing", "points to a previous publication"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			s, err := store.Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			at := time.Unix(1700000000, 0).UTC()
			first, err := s.Save(ctx, at, "first", nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			last, err := s.Save(ctx, at, "last", nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			root := filepath.Join(s.Root(), "ledger")
			path := filepath.Join(root, "LATEST")
			if name == "missing" {
				err = os.Remove(path)
			} else {
				err = os.WriteFile(path, []byte(first.Batch), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			sequence := func() string {
				t.Helper()
				b, err := os.ReadFile(filepath.Join(root, ".sequence"))
				if err != nil {
					t.Fatal(err)
				}
				return string(b)
			}
			before := sequence()
			if _, err := s.Save(ctx, at, "unexpected", nil, nil); err == nil || sequence() != before {
				t.Errorf("publication advanced with inconsistent LATEST: %v", err)
			}
			body, err := json.Marshal(first)
			if err != nil {
				t.Fatal(err)
			}
			proofs := map[string]evidence.Digest{first.Batch: evidence.DigestOf(body)}
			if n, err := s.PruneArchived(ctx, 1, true, proofs); err == nil || n != 0 {
				t.Errorf("approved pruning %d batches with inconsistent LATEST: %v", n, err)
			}
			if n, err := s.Prune(ctx, 1); err == nil || n != 0 {
				t.Errorf("pruned %d batches with inconsistent LATEST: %v", n, err)
			}
			for _, id := range []string{first.Batch, last.Batch} {
				if _, err := os.Stat(filepath.Join(root, id, "manifest.json")); err != nil {
					t.Fatalf("published batch lost: %v", err)
				}
			}
		})
	}
}

func TestPruneRequiresMatchingArchivedManifest(t *testing.T) {
	t.Parallel()
	ctx, dir := t.Context(), t.TempDir()
	s, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Unix(1000, 0)
	var first ledger.Manifest
	for i := range 2 {
		m, err := s.Save(ctx, at, "a", nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = m
		}
	}
	archived, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	proofs := map[string]evidence.Digest{first.Batch: evidence.DigestOf(archived)}
	first.Source = "b"
	modified, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "ledger", first.Batch, "manifest.json")
	if err := os.WriteFile(path, modified, 0600); err != nil {
		t.Fatal(err)
	}
	for _, preview := range []bool{true, false} {
		if n, err := s.PruneArchived(ctx, 1, preview, proofs); err == nil || n != 0 {
			t.Fatalf("prune preview=%v ignored stale proof: n=%d, %v", preview, n, err)
		}
		if _, err := os.Stat(path); err != nil {
			t.Fatal(err)
		}
	}
}

func TestBatchBindsModelAndMetricGeneration(t *testing.T) {
	t.Parallel()
	ctx, dir := t.Context(), t.TempDir()
	s, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Unix(2000, 0)
	id := device.Device{ID: "sw", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "h3c"}
	d := swtele.New(id, at)
	m, err := s.Save(ctx, at, "test", []*swtele.Device{d}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The same management address and inventory ID in another view must not
	// supply a replacement metric cache, even when its timestamp is identical.
	snap, err := s.Metrics(ctx, m.Batch)
	if err != nil {
		t.Fatal(err)
	}
	host := id.Mgmt.String()
	sample := snap.Devices[host]
	id.Labels = map[string]string{"view": "other"}
	sample.DeviceKey = swtele.ObservationKey(id)
	snap.Devices[host] = sample
	if err := s.SaveMetrics(ctx, snap); err == nil {
		t.Fatal("saved metrics with a different identity")
	}
	d.System.Version = "changed"
	body, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ledger", m.Batch, "devices", host+".json"), body, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Load(ctx, m.Batch); err == nil {
		t.Fatal("accepted modified model")
	}
}

func TestPublishedReceiptOwnsEvidence(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	at := time.Unix(1800000000, 0)
	d := swtele.New(device.Device{Mgmt: netip.MustParseAddr("192.0.2.1"), Labels: map[string]string{"view": "red"}}, at)
	d.Observe(swtele.DimCPU, evidence.StatusComplete)
	rc := cache.Receipt{Device: d.Identity, Source: cache.SourceCollected, Dimensions: []cache.DimensionReceipt{{
		Dimension: swtele.DimCPU, Status: evidence.StatusComplete, Source: cache.SourceCollected,
		Commands: []cache.CommandReceipt{{Command: "display cpu-usage", Source: cache.SourceCollected}},
	}}}
	in := ledger.Manifest{At: at, Receipts: []cache.Receipt{rc}}
	published, err := s.Publish(ctx, "", in, []*swtele.Device{d}, nil)
	if err != nil {
		t.Fatal(err)
	}
	rc.Device.Labels["view"] = "blue"
	rc.Dimensions[0].Commands[0].Source = cache.SourceFallback
	rc.Dimensions[0].Status = evidence.StatusPartial
	_, reread, err := s.Load(ctx, published.Batch)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(published.Receipts, reread.Receipts) {
		t.Fatal("input mutation changed the returned publication after it was committed")
	}
}
