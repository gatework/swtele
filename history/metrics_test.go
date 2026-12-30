package history_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/history"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/metrics"
)

func TestObservedMetricsPreservesRawAndScopesRefreshedHosts(t *testing.T) {
	t.Parallel()
	at := time.Unix(1, 0)
	const active, inherited, failed = "192.0.2.1", "192.0.2.2", "192.0.2.3"
	hosts := []string{active, inherited, failed}
	var devs []*swtele.Device
	for i, host := range hosts {
		d := swtele.New(device.Device{Mgmt: netip.MustParseAddr(host)}, at)
		d.Observe(swtele.DimCPU, evidence.StatusComplete)
		d.Collect(swtele.DimCPU, at)
		d.System.CPU = []swtele.CPULoad{{Now: swtele.Some(float64(i + 1))}}
		d.Observe(swtele.DimCounters, evidence.StatusComplete)
		d.Collect(swtele.DimCounters, at)
		p := d.Interfaces.Ensure("GE1/0/1")
		p.Kind, p.Counters.CRC = swtele.KindPhysical, swtele.Some(uint64(i))
		devs = append(devs, d)
	}
	raw := metrics.From("test", at, devs)
	m := ledger.Manifest{Devices: hosts, Refreshed: &ledger.Refreshed{Hosts: []string{active, failed}, Failed: []string{failed}, Dims: []evidence.Dimension{swtele.DimCPU}}}
	filtered := history.ObservedMetrics(m, raw)
	if len(filtered.Devices) != 1 || !filtered.Devices[active].Coverage.Complete(swtele.DimCPU) || filtered.Devices[active].Coverage.Complete(swtele.DimCounters) {
		t.Fatalf("unexpected refresh coverage: %v", filtered.Devices)
	}
	if len(raw.Devices) != 3 || !raw.Devices[active].Coverage.Complete(swtele.DimCounters) {
		t.Fatal("input snapshot was changed")
	}
	if got := metrics.Trend([]metrics.Snapshot{filtered}, metrics.CRC, nil, nil); len(got) != 0 {
		t.Fatalf("inherited CRC admitted: %v", got)
	}
	m.Refreshed = nil
	m.SourceHosts = []string{inherited}
	if got := history.ObservedMetrics(m, raw); len(got.Devices) != 1 || !got.Devices[inherited].Coverage.Complete(swtele.DimCounters) {
		t.Fatal("offline import used the wrong host set")
	}
}
