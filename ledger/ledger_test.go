package ledger_test

import (
	"encoding/json"
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
)

func TestNeighborModelBelongsToItsLedger(t *testing.T) {
	t.Parallel()
	at := time.Unix(1, 0)
	a := swtele.New(device.Device{Mgmt: netip.MustParseAddr("192.0.2.1")}, at)
	b := swtele.New(device.Device{Mgmt: netip.MustParseAddr("192.0.2.2")}, at)
	b.L2.MACs = []swtele.MACEntry{{MAC: swtele.MAC{2, 0, 0, 0, 0, 1}, Port: "Ethernet1/1", VLAN: 10}}
	a.Neighbors = []swtele.Neighbor{{MgmtAddr: b.Identity.Mgmt, Platform: "cisco X1"}}
	full := ledger.New("full", at, []*swtele.Device{a, b})
	target := full.AddressOwner(b.Identity.Mgmt)
	if target.System.Model != "X1" || target.System.ModelFrom != "neighbor" || b.System.Model != "" {
		t.Fatalf("neighbor model: ledger %q, source %q", target.System.Model, b.System.Model)
	}
	if full.ViewOf(b) != target || full.PortMACs(b, "Eth1/1") != 1 {
		t.Fatal("input observation lost its indexes")
	}
	scoped, _ := full.Scope([]*swtele.Device{target}, nil)
	if scoped.ViewOf(b) != scoped.AddressOwner(b.Identity.Mgmt) || scoped.PortMACs(b, "Eth1/1") != 1 || scoped.AddressOwner(b.Identity.Mgmt).System.Model != "" || target.System.Model != "X1" {
		t.Fatal("scoped ledger retained out-of-scope inference or changed parent")
	}
	manifest := ledger.Manifest{At: at, Index: map[string]ledger.DeviceIndex{
		b.Identity.Mgmt.String(): {Identity: b.Identity, LearnedModel: "manifest-model"},
	}}
	projected := manifest.IndexedLedger([]*swtele.Device{b})
	if projected.ViewOf(b).System.Model != "manifest-model" || b.System.Model != "" {
		t.Fatal("indexed projection lost the batch model or changed the source")
	}
	b.System.Model = "observed"
	if got := ledger.New("", at, []*swtele.Device{a, b}).AddressOwner(b.Identity.Mgmt); got.System.Model != "observed" || got.System.ModelFrom == "neighbor" {
		t.Fatal("runtime model superseded")
	}
}

func TestOptionalReportedRouteColumnsPreserveHistoricalDigest(t *testing.T) {
	t.Parallel()
	const old = `[{"vrf":"","family":"ipv4","observed_at":"2026-01-02T03:04:05Z","coverage":"complete","entries":[{"prefix":"192.0.2.0/24","protocol":"connected","selected":true,"next_hops":[{"preference":0,"metric":0,"action":"connected","interface":"Vlan-interface8"}]}]}]`
	var d swtele.Device
	if err := json.Unmarshal([]byte(old), &d.L3.Forwarding); err != nil {
		t.Fatal(err)
	}
	want := evidence.DigestString(old)
	digest, err := ledger.ForwardingDigest(&d)
	if err != nil || digest != want {
		t.Fatalf("historical route digest %s, want %s: %v", digest, want, err)
	}
	h := &d.L3.Forwarding[0].Entries[0].NextHops[0]
	h.Reported = swtele.ReportedRouteFields{Protocol: "Direct", NextHop: "192.0.2.1", Interface: "Vlan8"}
	withColumns, err := ledger.ForwardingDigest(&d)
	if err != nil || withColumns == want {
		t.Fatalf("reported columns missing from new digest: %v", err)
	}
}

func TestIndexOwnsIdentity(t *testing.T) {
	t.Parallel()
	d := swtele.New(device.Device{Mgmt: netip.MustParseAddr("192.0.2.1"), Labels: map[string]string{"view": "red"}}, time.Unix(1, 0))
	index := ledger.IndexDevice(d)
	d.Identity.Labels["view"] = "blue"
	if index.Identity.Labels["view"] != "red" {
		t.Error("index retained a mutable reference to device labels")
	}
	index.SelectionDevice().Identity.Labels["view"] = "changed"
	if index.Identity.Labels["view"] == "changed" {
		t.Error("selection changed the manifest identity")
	}
}
