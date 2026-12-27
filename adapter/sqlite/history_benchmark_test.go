package sqlite_test

import (
	"context"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/sqlite"
	"github.com/gatework/swtele/adapter/store"
	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
)

// Count full file-ledger reads through the same port used by archive backfill.
type measuredLedgers struct {
	*store.Store
	loads int
}

func (s *measuredLedgers) Load(ctx context.Context, batch string) (*ledger.Ledger, ledger.Manifest, error) {
	s.loads++
	return s.Store.Load(ctx, batch)
}

func BenchmarkHistory(b *testing.B) {
	ctx := b.Context()
	dir := b.TempDir()
	files, err := store.Open(dir)
	if err != nil {
		b.Fatal(err)
	}
	s := &measuredLedgers{Store: files}
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	const hosts = 64
	const perHost = 15625
	devices := make([]*swtele.Device, hosts)
	for n := range devices {
		host := netip.AddrFrom4([4]byte{192, 0, 2, byte(n + 1)})
		d := swtele.New(device.Device{Mgmt: host}, at)
		d.Observe(swtele.DimMAC, evidence.StatusComplete)
		d.Collect(swtele.DimMAC, at)
		d.L2.MACs = make([]swtele.MACEntry, perHost)
		for i := range d.L2.MACs {
			d.L2.MACs[i] = swtele.MACEntry{MAC: swtele.MAC{2, 0, byte(n), 0, byte(i >> 8), byte(i)}, Port: "GE1/0/1", Kind: swtele.MACDynamic, VLAN: 100}
		}
		devices[n] = d
	}
	m, err := s.Publish(ctx, "", ledger.Manifest{At: at}, devices, nil)
	if err != nil {
		b.Fatal(err)
	}
	resource := func(b *testing.B) *bootstrap.Resources {
		b.Helper()
		return &bootstrap.Resources{Data: b.TempDir(), App: &workflow.App{Ledgers: s}, Policy: assess.Policy{OnlyEnabled: true}}
	}
	b.Run("ColdBackfill", func(b *testing.B) {
		s.loads = 0
		for range b.N {
			b.StopTimer()
			r := resource(b)
			b.StartTimer()
			if n, err := r.BackfillHistory(ctx); err != nil || n.Indexed != 1 {
				b.Fatalf("backfill %v: %v", n, err)
			}
		}
		b.ReportMetric(float64(s.loads)/float64(b.N), "loads/op")
	})
	r := resource(b)
	if _, err := r.BackfillHistory(ctx); err != nil {
		b.Fatal(err)
	}
	b.Run("IncrementalBackfill", func(b *testing.B) {
		latest, err := s.Latest(ctx)
		if err != nil {
			b.Fatal(err)
		}
		parent, err := s.Manifest(ctx, latest)
		if err != nil {
			b.Fatal(err)
		}
		s.loads = 0
		for range b.N {
			b.StopTimer()
			sample := parent.At.Add(time.Minute)
			d := swtele.New(devices[0].Identity, sample)
			d.L2 = devices[0].L2
			d.Observe(swtele.DimMAC, evidence.StatusComplete)
			d.Collect(swtele.DimMAC, sample)
			child, err := s.SaveDerived(ctx, parent, sample, []*swtele.Device{d}, []evidence.Dimension{swtele.DimMAC})
			if err != nil {
				b.Fatal(err)
			}
			b.StartTimer()
			if _, err := r.BackfillHistory(ctx); err != nil {
				b.Fatal(err)
			}
			b.StopTimer()
			meta, rows, err := r.Archive().DeviceTable(ctx, child.Batch, d.Identity.Mgmt.String(), swtele.DimMAC, netip.Addr{}, d.L2.MACs[0].MAC)
			if err != nil || !meta.ObservedAt.Equal(sample) || len(rows) != 1 {
				b.Fatalf("refreshed FDB at %v: observed %v, %d rows, error %v", sample, meta.ObservedAt, len(rows), err)
			}
			parent = child
		}
		b.ReportMetric(float64(s.loads)/float64(b.N), "loads/op")
	})
	var targets []string
	for n := range 16 {
		targets = append(targets, devices[n].L2.MACs[1].MAC.String())
	}
	for _, n := range []int{1, 16} {
		b.Run(fmt.Sprintf("Targeted/%d", n), func(b *testing.B) {
			for b.Loop() {
				l, _, err := sqlite.LoadAddressBatch(ctx, r.Data, m.Batch, m.At, targets[:n])
				if err != nil {
					b.Fatal(err)
				}
				if len(l.MACs(devices[n-1].L2.MACs[1].MAC)) != 1 {
					b.Fatal("missing FDB row")
				}
			}
		})
	}
}
