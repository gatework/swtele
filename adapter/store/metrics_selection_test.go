package store_test

import (
	"bytes"
	"encoding/json"
	"fmt"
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
	"github.com/gatework/swtele/metrics"
)

const selectedMetricHost = "192.0.2.1"

func metricFixture(tb testing.TB, hosts, ports int) (*store.Store, metrics.Snapshot, string) {
	tb.Helper()
	s, err := store.Open(tb.TempDir())
	if err != nil {
		tb.Fatal(err)
	}
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	devs := make([]*swtele.Device, hosts)
	for i := range devs {
		devs[i] = swtele.New(device.Device{Mgmt: netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)})}, at)
	}
	m, err := s.Save(tb.Context(), at, "test", devs, nil)
	if err != nil {
		tb.Fatal(err)
	}
	snap := metrics.From(m.Batch, at, devs)
	for host, d := range snap.Devices {
		for p := range ports {
			d.Ports[fmt.Sprintf("GE1/0/%d", p+1)] = metrics.Port{CRC: swtele.Some(uint64(p)), Util: swtele.Some(0.5)}
		}
		snap.Devices[host] = d
	}
	if err := s.SaveMetrics(tb.Context(), snap); err != nil {
		tb.Fatal(err)
	}
	return s, snap, filepath.Join(s.Root(), "ledger", m.Batch)
}

func TestMetricsFallbackRejectsInvalidGenerationWithoutReturningRows(t *testing.T) {
	t.Parallel()
	s, snap, dir := metricFixture(t, 2, 2)
	if err := os.Remove(filepath.Join(dir, "metrics-index.json")); err != nil {
		t.Fatal(err)
	}
	const other = "192.0.2.2"
	d := snap.Devices[other]
	d.DeviceKey = "wrong generation"
	snap.Devices[other] = d
	body, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "metrics.json"), body, 0600); err != nil {
		t.Fatal(err)
	}
	for _, hosts := range []map[string]bool{{selectedMetricHost: true}, {other: true}, nil} {
		got, err := s.MetricsFor(t.Context(), snap.Batch, hosts)
		if err == nil || len(got.Devices) != 0 {
			t.Errorf("selection %v: returned %d rows with error %v", hosts, len(got.Devices), err)
		}
	}
}

func BenchmarkMetricsForSingleHost(b *testing.B) {
	selected := map[string]bool{selectedMetricHost: true}
	for _, mode := range []string{"indexed", "fallback"} {
		b.Run(mode, func(b *testing.B) {
			s, snap, dir := metricFixture(b, 64, 48)
			if mode == "fallback" {
				if err := os.Remove(filepath.Join(dir, "metrics-index.json")); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportAllocs()
			for b.Loop() {
				got, err := s.MetricsFor(b.Context(), snap.Batch, selected)
				if err != nil || len(got.Devices) != 1 || len(got.Devices[selectedMetricHost].Ports) != 48 {
					b.Fatalf("invalid selection: %v", err)
				}
			}
		})
	}
}

func TestMetricsSelectionSurvivesStaleIndex(t *testing.T) {
	t.Parallel()
	s, snap, dir := metricFixture(t, 2, 3)
	ctx := t.Context()
	const other = "192.0.2.2"
	hosts := map[string]bool{selectedMetricHost: true, other: false}
	want, err := s.MetricsFor(ctx, snap.Batch, hosts)
	if err != nil || len(want.Devices) != 1 || len(want.Devices[selectedMetricHost].Ports) != 3 {
		t.Fatalf("expected one indexed device with three ports: %v", err)
	}
	index := filepath.Join(dir, "metrics-index.json")
	if err := os.WriteFile(index, []byte(`{"batch":"stale"}`), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := s.MetricsFor(ctx, snap.Batch, hosts)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("stale index lost selected samples: %+v, %v", got, err)
	}
	// An unrelated port must not require decoding when selecting one host.
	// Both the complete path and a direct request for that port remain strict.
	body, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	idx := bytes.Index(body, []byte(other))
	if idx < 0 {
		t.Fatal("missing second device")
	}
	body = append(body[:idx:idx], bytes.Replace(body[idx:], []byte(`"crc":0`), []byte(`"unknown":0`), 1)...)
	path := filepath.Join(dir, "metrics.json")
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
	got, err = s.MetricsFor(ctx, snap.Batch, hosts)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("unrelated port affected selected samples: %+v, %v", got, err)
	}
	for _, selection := range []map[string]bool{nil, {other: true}} {
		got, err = s.MetricsFor(ctx, snap.Batch, selection)
		if err == nil || len(got.Devices) != 0 {
			t.Errorf("invalid selected data returned: %+v, %v", got, err)
		}
	}
	if err := os.WriteFile(path, append(body, 'x'), 0600); err != nil {
		t.Fatal(err)
	}
	got, err = s.MetricsFor(ctx, snap.Batch, hosts)
	if err == nil || len(got.Devices) != 0 {
		t.Errorf("trailing data accepted: %+v, %v", got, err)
	}
}

func TestMetricsWindowRejectsUnverifiedReceipt(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	at := time.Unix(1800000000, 0)
	d := swtele.New(device.Device{Mgmt: netip.MustParseAddr(selectedMetricHost)}, at)
	d.Observe(swtele.DimCPU, evidence.StatusComplete)
	d.Collect(swtele.DimCPU, at)
	d.System.CPU = []swtele.CPULoad{{Now: swtele.Some(99.0)}}
	first, err := s.Save(ctx, at, "test", []*swtele.Device{d}, nil)
	if err != nil {
		t.Fatal(err)
	}
	m, err := s.Publish(ctx, first.Batch, ledger.Manifest{At: at.Add(time.Minute), Receipts: []cache.Receipt{{Device: d.Identity, Source: cache.SourceCollected}}}, []*swtele.Device{d}, nil)
	if err != nil {
		t.Fatal(err)
	}
	selected := map[string]bool{selectedMetricHost: true}
	raw, err := s.MetricsFor(ctx, m.Batch, selected)
	if err != nil || raw.Devices[selectedMetricHost].CPU.Or(0) != 99 {
		t.Fatalf("raw snapshot lost: %v", err)
	}
	valid, err := s.MetricsWindow(ctx, m.Batch, 2, selected)
	if err != nil || len(valid) != 2 || valid[1].Devices[selectedMetricHost].Coverage.Complete(swtele.DimCPU) {
		t.Fatalf("unobserved CPU allowed: %v", err)
	}
	path := filepath.Join(s.Root(), "ledger", m.Batch, "receipts.json")
	if err := os.WriteFile(path, []byte("[]"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, hosts := range []map[string]bool{selected, nil} {
		if got, err := s.MetricsWindow(ctx, m.Batch, 2, hosts); err == nil || len(got) > 0 {
			t.Errorf("returned %d batches for corrupt receipt: %v", len(got), err)
		}
	}
}
