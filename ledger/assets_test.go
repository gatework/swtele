package ledger_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
)

func TestAssetHistoryUsesOnlyObservedDimensions(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	d := swtele.New(device.Device{ID: "edge", Mgmt: netip.MustParseAddr("192.0.2.1")}, at)
	for _, dim := range []evidence.Dimension{swtele.DimSystem, swtele.DimVersion, swtele.DimOpticsInv} {
		d.Observe(dim, evidence.StatusComplete)
		d.Collect(dim, at)
	}
	d.System.Model, d.System.ModelFrom, d.System.Version = "inferred", "neighbor", "v1"
	d.Interfaces.Ensure("Gi1").Optics = &swtele.Transceiver{Present: true, Inventory: swtele.XcvrInventory{Serial: "module1"}}
	m := ledger.Manifest{Batch: "b", At: at, Devices: []string{d.Identity.Mgmt.String()}}
	rows := func() []ledger.AssetObservation { return ledger.AssetRows(m, []*swtele.Device{d}, device.Selector{}) }
	if r := rows()[0]; r.Model != "" || r.Version != "v1" || len(r.Optics) != 1 || r.Optics[0].Serial != "module1" || !r.Observed.Equal(at) {
		t.Fatal(r)
	}
	m.Refreshed = &ledger.Refreshed{Hosts: m.Devices, Dims: []evidence.Dimension{swtele.DimCPU}}
	if r := rows()[0]; r.Status != "unobserved" || !r.Observed.IsZero() || r.Version != "" || len(r.Optics) != 0 || r.SystemCoverage != evidence.StatusNotRequested {
		t.Fatal(r)
	}
	m.Refreshed.Hosts = nil
	if got := rows(); len(got) != 0 {
		t.Fatalf("inherited observation counted twice: %+v", got)
	}
}

func TestAssetRowsHandlesFailedWithoutReceipt(t *testing.T) {
	t.Parallel()
	m := ledger.Manifest{Failed: []string{"192.0.2.1"}, Unsupported: []string{"192.0.2.2"}}
	got := ledger.AssetRows(m, nil, device.Selector{})
	if len(got) != 2 || got[0].Device.Mgmt.String() != m.Failed[0] || got[0].Status != "failed" || got[1].Device.Mgmt.String() != m.Unsupported[0] || got[1].Status != "unsupported" {
		t.Fatalf("missing failed members: %+v", got)
	}
}

func TestAssetHistoryOwnsIdentity(t *testing.T) {
	t.Parallel()
	id := device.Device{Mgmt: netip.MustParseAddr("192.0.2.1"), Labels: map[string]string{"view": "blue"}}
	d := swtele.New(id, time.Unix(1800000000, 0))
	host := id.Mgmt.String()
	m := ledger.Manifest{Devices: []string{host}, Unavailable: map[string]device.Device{host: id}}
	for _, failed := range []bool{false, true} {
		if failed {
			m.Failed = m.Devices
		}
		rows := ledger.AssetRows(m, []*swtele.Device{d}, device.Selector{})
		if len(rows) != 1 {
			t.Fatal(len(rows))
		}
		rows[0].Device.Labels["view"] = "red"
		if d.Identity.Labels["view"] != "blue" || id.Labels["view"] != "blue" {
			t.Fatal("asset projection changed input labels")
		}
	}
}
