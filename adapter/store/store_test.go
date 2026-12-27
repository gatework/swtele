package store_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/store"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/metrics"
)

func TestIncompatibleBatchRequiresExplicitBuild(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	d := swtele.New(device.Device{Mgmt: netip.MustParseAddr("192.0.2.1")}, time.Unix(100, 0))
	old, err := s.Save(ctx, d.Observed, "", []*swtele.Device{d}, nil)
	if err != nil {
		t.Fatal(err)
	}
	old.Schema = 2
	path := filepath.Join(s.Root(), "ledger", old.Batch, "manifest.json")
	data, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.Load(ctx, old.Batch); !errors.Is(err, ledger.ErrRebuildRequired) {
		t.Fatal(err)
	}
	if _, err = s.SaveDerived(ctx, old, d.Observed, []*swtele.Device{d}, nil); !errors.Is(err, ledger.ErrRebuildRequired) {
		t.Fatal(err)
	}
	if _, err = s.Save(ctx, d.Observed.Add(time.Hour), "", []*swtele.Device{d}, nil); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil || !slices.Equal(data, got) {
		t.Fatal("old manifest changed", err)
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
	metricsPath := func(batch string) string { return filepath.Join(s.Root(), "ledger", batch, "metrics.json") }
	if err := os.Remove(metricsPath(parent.Batch)); err != nil {
		t.Fatal(err)
	}
	d.Observed = at.Add(time.Hour)
	d.Collect(swtele.DimCPU, d.Observed)
	d.Collect(swtele.DimCounters, at)
	d.Observe(swtele.DimCounters, evidence.StatusComplete)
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
	path := metricsPath(child.Batch)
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
	for _, invalid := range []string{fmt.Sprintf(`{"schema":1,"batch":%q,"at":%q,"devices":{}}`, child.Batch, at.Format(time.RFC3339)), "{", `{"schema":2}`, fmt.Sprintf(`{"schema":999,"batch":%q}`, child.Batch)} {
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

func TestIndexedReadOpensOnlySelectedHostsAndDirectPeers(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	at := time.Unix(1800000000, 0).UTC()
	makeDev := func(name, ip string) *swtele.Device {
		return swtele.New(device.Device{Name: name, ID: name, Mgmt: netip.MustParseAddr(ip)}, at)
	}
	a, b, c := makeDev("inventory-a", "192.0.2.1"), makeDev("b", "192.0.2.2"), makeDev("c", "192.0.2.3")
	a.Config = &swtele.DeviceConfig{Hostname: "configured-a"}
	b.Neighbors = []swtele.Neighbor{{System: "inventory-a", MgmtAddr: a.Identity.Mgmt, Platform: "model-a"}, {MgmtAddr: c.Identity.Mgmt}}
	m, err := s.Save(ctx, at, "", []*swtele.Device{a, b, c}, nil)
	if err != nil {
		t.Fatal(err)
	}
	sel, err := device.ParseSelector("configured-a")
	if err != nil {
		t.Fatal(err)
	}
	path := func(d *swtele.Device) string {
		return filepath.Join(s.Root(), "ledger", m.Batch, "devices", d.Identity.Mgmt.String()+".json")
	}
	if err = os.WriteFile(path(c), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	selected := ledger.Selection{Selectors: []device.Selector{sel}, PeerHops: 1}
	l, _, err := s.LoadSelected(ctx, m.Batch, selected)
	if err != nil || l.Len() != 2 || l.ByMgmt(a.Identity.Mgmt).System.Model != "model-a" || l.ByMgmt(b.Identity.Mgmt) == nil {
		t.Fatalf("incoming peer or model: %v", err)
	}
	selected.PeerHops = 2
	if got := m.ReadHosts(selected); len(got) != 3 || got[2] != c.Identity.Mgmt.String() {
		t.Fatalf("two-hop read scope: %v", got)
	}
	if _, _, err = s.LoadSelected(ctx, m.Batch, selected); err == nil {
		t.Fatal("second-hop payload was not checked")
	}
	selected.PeerHops = 1
	if err = os.WriteFile(path(b), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.LoadSelected(ctx, m.Batch, selected); err == nil {
		t.Fatal("peer payload was not checked")
	}
	selected.PeerHops = 0
	l, _, err = s.LoadSelected(ctx, m.Batch, selected)
	if err != nil || l.Len() != 1 || l.ByMgmt(a.Identity.Mgmt).System.Model != "model-a" {
		t.Fatalf("local read opened an unrelated device: %v", err)
	}
	if _, _, err = s.Load(ctx, m.Batch); err == nil {
		t.Fatal("fleet load ignored corruption")
	}
}

func TestLegacyTrendRequiresRebuild(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	s, err := store.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	host := "192.0.2.7"
	at := time.Date(2026, 1, 1, 1, 0, 0, 0, time.UTC)
	d := swtele.New(device.Device{ID: "recorded-id", Mgmt: netip.MustParseAddr(host)}, at)
	d.Collect(swtele.DimCPU, at)
	m, err := s.Save(t.Context(), at, "", []*swtele.Device{d}, nil)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "ledger", m.Batch, "metrics.json")
	legacy := fmt.Sprintf(`{"schema":2,"batch":%q,"at":%q,"devices":{%q:{"name":"former","collected":{"cpu":%q},"ports":{}}}}`, m.Batch, at.Format(time.RFC3339), host, at.Format(time.RFC3339))
	if err := os.WriteFile(path, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	reader, err := store.OpenReadOnly(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, selection := range []map[string]bool{nil, {host: true}} {
		if _, err := reader.MetricsFor(t.Context(), m.Batch, selection); !errors.Is(err, ledger.ErrRebuildRequired) {
			t.Fatalf("legacy metrics accepted for %v: %v", selection, err)
		}
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != legacy {
		t.Fatal("read changed legacy metrics", err)
	}
}

func TestOversizedManifestPreservesLatest(t *testing.T) {
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	first, err := s.Save(t.Context(), at, "test", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Save(t.Context(), at.Add(time.Minute), strings.Repeat("x", 16<<20), nil, nil); err == nil {
		t.Fatal("published a manifest beyond the read limit")
	}
	if _, m, err := s.Load(t.Context(), ""); err != nil || m.Batch != first.Batch {
		t.Fatalf("latest after failed publication: %s, %v", m.Batch, err)
	}
	if all, err := s.Batches(); err != nil || len(all) != 1 || all[0] != first.Batch {
		t.Fatalf("published batches: %v, %v", all, err)
	}
}
