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

// Measure the publication filter alone, with many endpoints per managed switch.
func BenchmarkObservedWindow(b *testing.B) {
	at := time.Unix(1700000000, 0).UTC()
	m := ledger.Manifest{Refreshed: &ledger.Refreshed{}}
	var devices []*swtele.Device
	var rows []locate.Sighting
	for i := range 192 {
		host := netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)})
		id := device.Device{Mgmt: host, ID: host.String(), Platform: "h3c"}
		d := swtele.New(id, at)
		d.Observe(swtele.DimMAC, evidence.StatusComplete)
		devices = append(devices, d)
		m.Refreshed.Hosts = append(m.Refreshed.Hosts, id.ID)
		m.Receipts = append(m.Receipts, cache.Receipt{Device: id, Stored: true, Source: cache.SourceCollected,
			Dimensions: []cache.DimensionReceipt{{Dimension: swtele.DimMAC, Status: evidence.StatusComplete, Source: cache.SourceCollected, ObservedAt: at}}})
		for j := range 128 {
			rows = append(rows, locate.Sighting{Mgmt: id.ID, ObservedAt: at, MAC: swtele.MAC{2, 0, 0, 0, byte(i), byte(j)}})
		}
	}
	v := &workflow.View{Ledger: ledger.New("test", at, devices), Manifest: m}
	b.ReportAllocs()
	for b.Loop() {
		if n := len(observedWindow(v, rows, time.Time{})); n != len(rows) {
			b.Fatalf("got %d of %d observations", n, len(rows))
		}
	}
}
