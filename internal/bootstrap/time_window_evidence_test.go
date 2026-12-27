package bootstrap

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
)

func TestEndpointWindowUsesRoundProof(t *testing.T) {
	t.Parallel()
	at := time.Unix(1700000000, 0).UTC()
	host := "192.0.2.10"
	id := device.Device{ID: "access", Mgmt: netip.MustParseAddr(host), Platform: "h3c"}
	for _, tc := range []struct {
		name   string
		change func(*ledger.Manifest)
		want   int
	}{
		{"observed", func(*ledger.Manifest) {}, 3},
		{"reused", func(m *ledger.Manifest) { m.Receipts[0].Dimensions[0].Source = cache.SourceReused }, 3},
		{"missing ARP", func(m *ledger.Manifest) { m.Receipts[0].Dimensions = m.Receipts[0].Dimensions[:1] }, 2},
		{"partial MAC", func(m *ledger.Manifest) { m.Receipts[0].Dimensions[0].Status = evidence.StatusPartial }, 1},
		{"expired fallback", func(m *ledger.Manifest) { m.Receipts[0].Source = cache.SourceFallback }, 0},
		{"failed this round", func(m *ledger.Manifest) { m.Refreshed.Failed = []string{host} }, 0},
		{"other view", func(m *ledger.Manifest) { m.Receipts[0].Device.Labels = map[string]string{"view": "other"} }, 0},
		{"fallback command", func(m *ledger.Manifest) {
			m.Receipts[0].Dimensions[0].Commands = []cache.CommandReceipt{{Source: cache.SourceFallback}}
		}, 1},
		{"duplicate receipt", func(m *ledger.Manifest) { m.Receipts = append(m.Receipts, m.Receipts[0]) }, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d := swtele.New(id, at)
			d.Observe(swtele.DimMAC, evidence.StatusComplete)
			d.Observe(swtele.DimARP, evidence.StatusComplete)
			m := ledger.Manifest{Refreshed: &ledger.Refreshed{Hosts: []string{host}}, Receipts: []cache.Receipt{{
				Device: id, Stored: true, Source: cache.SourceCollected, Dimensions: []cache.DimensionReceipt{
					{Dimension: swtele.DimMAC, Status: evidence.StatusComplete, Source: cache.SourceCollected},
					{Dimension: swtele.DimARP, Status: evidence.StatusComplete, Source: cache.SourceCollected},
				},
			}}}
			tc.change(&m)
			v := &workflow.View{Ledger: ledger.New("batch", at, []*swtele.Device{d}), Manifest: m}
			rows := []locate.Sighting{
				{Mgmt: host, ObservedAt: at},
				{Ports: []locate.Port{{Mgmt: host}}, ObservedAt: at},
				{Confidence: locate.Ambiguous, Bindings: []locate.Binding{{Mgmt: host}}, ObservedAt: at},
			}
			got := observedWindow(v, rows, at)
			if len(got) != tc.want {
				t.Fatalf("retained %d observations, want %d", len(got), tc.want)
			}
			if len(got) == 1 && len(got[0].Bindings) == 0 {
				t.Fatal("lost surviving ARP observation")
			}
			for _, removed := range rows[len(got):] {
				if removed.Mgmt != "" || removed.Bindings != nil || removed.Ports != nil || !removed.ObservedAt.IsZero() {
					t.Fatal("filtered rows kept references to stale observations")
				}
			}
		})
	}
}
