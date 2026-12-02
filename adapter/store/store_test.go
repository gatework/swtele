package store_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/store"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/metrics"
)

func TestLegacyReceiptSurvivesParentPruning(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	at := time.Unix(100, 0).UTC()
	d := swtele.New(device.Device{Mgmt: netip.MustParseAddr("192.0.2.1")}, at)
	d.Observe(swtele.DimInterfaces, evidence.StatusComplete)
	d.Collect(swtele.DimInterfaces, at)
	rc := cache.Receipt{Device: d.Identity, Source: cache.SourceCollected, Dimensions: []cache.DimensionReceipt{{
		Dimension: swtele.DimInterfaces, Status: evidence.StatusPartial, Source: cache.SourceCollected, ObservedAt: at,
		Commands: []cache.CommandReceipt{{Command: "show interface", Source: cache.SourceCollected, ObservedAt: at,
			Digest: evidence.DigestString("synthetic response")}, {Command: "show interface brief", Source: cache.SourceUnavailable}},
	}}}
	inputs := map[string]evidence.Digest{d.Identity.Mgmt.String(): evidence.DigestString("synthetic capture")}
	parent, err := s.Publish(ctx, "", ledger.Manifest{At: at, Inputs: inputs, Receipts: []cache.Receipt{rc}}, []*swtele.Device{d}, nil)
	if err != nil {
		t.Fatal(err)
	}
	setLegacySchema := func(m ledger.Manifest) {
		t.Helper()
		m.Schema = 1
		body, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(s.Root(), "ledger", m.Batch, "manifest.json"), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	setLegacySchema(parent)
	check := func() {
		t.Helper()
		l, _, err := s.Load(ctx, "")
		if err != nil {
			t.Fatal(err)
		}
		stored := l.Device(d.Identity.Mgmt.String())
		obs := stored.Acquisition[swtele.DimInterfaces]
		if stored.Coverage.Status(swtele.DimInterfaces) != evidence.StatusPartial || !obs.ObservedAt.Equal(at) ||
			!slices.Equal(obs.Commands, rc.Dimensions[0].Commands) {
			t.Fatalf("legacy model: %+v", obs)
		}
	}
	check()
	// Version-one replays lost their receipts even when the exact source
	// batch was still present. This raw fingerprint links the two.
	replayed, err := s.Publish(ctx, parent.Batch, ledger.Manifest{At: at.Add(time.Minute), Inputs: inputs, ReplayedFrom: parent.Batch}, []*swtele.Device{d}, nil)
	if err != nil {
		t.Fatal(err)
	}
	setLegacySchema(replayed)
	check()
	other := swtele.New(device.Device{Mgmt: netip.MustParseAddr("192.0.2.2")}, at.Add(time.Hour))
	child, err := s.SaveDerived(ctx, replayed, other.Observed, []*swtele.Device{other}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := s.Prune(ctx, 1); err != nil || n != 2 {
		t.Fatalf("pruned %d, error %v", n, err)
	}
	check()
	// A v1 online replay with its only ancestor already pruned has no
	// recoverable command plan, even when its successful reply decoded fully.
	missing, err := s.Publish(ctx, child.Batch, ledger.Manifest{At: at.Add(2 * time.Hour), Inputs: inputs, ReplayedFrom: parent.Batch}, []*swtele.Device{d}, nil)
	if err != nil {
		t.Fatal(err)
	}
	setLegacySchema(missing)
	app := workflow.App{Ledgers: s, Now: func() time.Time { return at.Add(time.Minute) }}
	loadFresh := func() (workflow.RefreshResult, *swtele.Device, error) {
		t.Helper()
		v, err := app.Open(ctx, "", false)
		if err != nil {
			t.Fatal(err)
		}
		dev := v.Ledger.Device(d.Identity.Mgmt.String())
		res, _, err := app.Refresh(ctx, v, workflow.RefreshRequest{Devices: []*swtele.Device{dev}, Dims: []evidence.Dimension{swtele.DimInterfaces}, MaxAge: time.Hour})
		return res, dev, err
	}
	res, gap, err := loadFresh()
	if !errors.Is(err, workflow.ErrNoRefresher) || len(res.Fresh) != 0 || !gap.UnverifiedPlan ||
		gap.Coverage.Status(swtele.DimInterfaces) != evidence.StatusPartial || len(gap.Acquisition) != 0 {
		t.Fatalf("lost online plan: reused %v, status %s, error %v", res.Fresh, gap.Coverage.Status(swtele.DimInterfaces), err)
	}
	// A pure offline import still describes the snapshot's decoded coverage.
	offline, err := s.Publish(ctx, missing.Batch, ledger.Manifest{At: at.Add(3 * time.Hour), Inputs: inputs}, []*swtele.Device{d}, nil)
	if err != nil {
		t.Fatal(err)
	}
	setLegacySchema(offline)
	res, imported, err := loadFresh()
	if err != nil || len(res.Fresh) != 1 || imported.UnverifiedPlan || len(imported.Acquisition) != 0 {
		t.Fatalf("legacy offline input: reused %v, unverified %v, error %v", res.Fresh, imported.UnverifiedPlan, err)
	}
}

func TestRoundTripAndPrune(t *testing.T) {
	t.Parallel()
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	d := swtele.New(device.Device{Name: "sw1", Mgmt: netip.MustParseAddr("192.0.2.1")}, time.Unix(100, 0))
	d.Observe(swtele.DimInterfaces, evidence.StatusComplete)
	i := d.Interfaces.Ensure("GigabitEthernet1/0/1")
	i.Speed = swtele.Some[uint64](1e9)
	i.Optics = &swtele.Transceiver{Present: true, Lanes: []swtele.Lane{{Index: 1, RxPower: swtele.Reading{Value: swtele.Some(-3.5)}}}}
	for n := range 3 {
		if _, err := s.Save(t.Context(), time.Unix(int64(1000+n), 0), "test", []*swtele.Device{d}, nil); err != nil {
			t.Fatal(err)
		}
	}
	l, m, err := s.Load(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	got := l.Device("sw1")
	if got == nil || m.Devices[0] != "192.0.2.1" || got.Coverage.Status(swtele.DimInterfaces) != evidence.StatusComplete {
		t.Fatalf("loaded %+v %+v", got, m)
	}
	gi := got.Interfaces.Get("GE1/0/1")
	if gi.Speed.V != 1e9 || gi.Optics.Lanes[0].RxPower.Value.V != -3.5 || gi.Counters.CRC.OK {
		t.Errorf("interface %+v", gi)
	}
	if n, err := s.Prune(t.Context(), 1); err != nil || n != 2 {
		t.Fatalf("prune = %d, %v", n, err)
	}
	if all, _ := s.Batches(); len(all) != 1 || all[0] != m.Batch {
		t.Errorf("batches after prune %v", all)
	}
}

func TestMetricsRebuildFromOwningBatch(t *testing.T) {
	t.Parallel()
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	d := swtele.New(device.Device{Mgmt: netip.MustParseAddr("192.0.2.1")}, at)
	i := d.Interfaces.Ensure("GE1/0/1")
	i.Kind, i.Counters.CRC = swtele.KindPhysical, swtele.Some[uint64](1<<55+1)
	parent, err := s.Save(t.Context(), at, "", []*swtele.Device{d}, nil)
	if err != nil {
		t.Fatal(err)
	}
	legacy := func(batch string) string {
		t.Helper()
		path := filepath.Join(s.Root(), "ledger", batch, "metrics.json")
		old := fmt.Sprintf(`{"schema":1,"batch":%q,"at":%q,"devices":{"192.0.2.1":{"observed":%q,"ports":{"GE1/0/1":{"crc":2}}}}}`, batch, at.Format(time.RFC3339), at.Format(time.RFC3339))
		if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	legacy(parent.Batch)
	d.Observed = at.Add(time.Hour)
	d.Collect(swtele.DimCPU, d.Observed)
	d.Collect(swtele.DimCounters, at)
	child, err := s.SaveDerived(t.Context(), parent, d.Observed, []*swtele.Device{d}, []evidence.Dimension{swtele.DimCPU})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Prune(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Metrics(t.Context(), parent.Batch); !errors.Is(err, store.ErrNoBatch) {
		t.Fatalf("pruned cache was recreated: %v", err)
	}
	path := legacy(child.Batch)
	app := &workflow.App{Ledgers: s}
	read := func() {
		t.Helper()
		snaps, err := app.Snapshots(t.Context(), child.Batch, 1)
		if err != nil {
			t.Fatal(err)
		}
		m := snaps[0].Devices["192.0.2.1"]
		if snaps[0].Schema != metrics.Schema || m.Ports["GE1/0/1"].CRC.V != 1<<55+1 || !m.Collected[swtele.DimCounters].Equal(at) {
			t.Fatalf("child snapshot rebuilt from wrong evidence: %+v", snaps[0])
		}
	}
	read()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	read()
	for _, invalid := range []string{"{", `{"schema":2}`, fmt.Sprintf(`{"schema":999,"batch":%q}`, child.Batch)} {
		if err := os.WriteFile(path, []byte(invalid), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := app.Snapshots(t.Context(), child.Batch, 1); err == nil {
			t.Fatal("corrupt or unsupported metrics accepted")
		}
		got, err := os.ReadFile(path)
		if err != nil || string(got) != invalid {
			t.Fatalf("corrupt evidence was overwritten: %v", err)
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	devicePath := filepath.Join(filepath.Dir(path), "devices", "192.0.2.1.json")
	if err := os.WriteFile(devicePath, []byte(`{"interfaces":[null]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Metrics(t.Context(), child.Batch); err == nil {
		t.Error("rebuilt cache from corrupt device file")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("unexpected cache after failed rebuild: %v", err)
	}
}

func TestPublishConflictsAndIncompleteBatch(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	at := time.Unix(100, 0)
	d := swtele.New(device.Device{Mgmt: netip.MustParseAddr("192.0.2.1")}, at)
	parent, err := s.Save(ctx, at, "test", []*swtele.Device{d}, nil)
	if err != nil {
		t.Fatal(err)
	}
	results := make([]error, 2)
	var wg sync.WaitGroup
	for i := range results {
		wg.Go(func() { _, results[i] = s.SaveDerived(ctx, parent, at, []*swtele.Device{d}, nil) })
	}
	wg.Wait()
	conflicts := 0
	for _, err := range results {
		if errors.Is(err, store.ErrBatchChanged) {
			conflicts++
		} else if err != nil {
			t.Fatal(err)
		}
	}
	if conflicts != 1 {
		t.Fatalf("conflicting publishers: %v", results)
	}
	latest, err := s.Latest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "ledger", latest, "devices", "192.0.2.1.json")); err != nil {
		t.Fatal(err)
	}
	_, err = s.Publish(ctx, latest, ledger.Manifest{At: at, Parent: latest}, nil, nil)
	list, lerr := s.Batches()
	got, gerr := s.Latest(ctx)
	if err == nil || lerr != nil || gerr != nil || got != latest || len(list) != 2 {
		t.Fatalf("failed publication %s %v %v %v %v", got, list, err, lerr, gerr)
	}
}
