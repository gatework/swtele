package delta_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/delta"
	"github.com/gatework/swtele/ledger"
)

func dev(mgmt string, up bool, serial string, nbr bool) *swtele.Device {
	d := swtele.New(device.Device{Name: mgmt, Mgmt: netip.MustParseAddr(mgmt)}, time.Unix(0, 0))
	for _, dim := range []evidence.Dimension{swtele.DimInterfaces, swtele.DimOpticsInv, swtele.DimNeighbors} {
		d.Observe(dim, evidence.StatusComplete)
	}
	i := d.Interfaces.Ensure("GigabitEthernet1/0/1")
	i.Kind, i.Oper = swtele.KindPhysical, swtele.StateDown
	if up {
		i.Oper = swtele.StateUp
	}
	i.Optics = &swtele.Transceiver{Present: true, Inventory: swtele.XcvrInventory{Serial: serial}}
	if nbr {
		d.Neighbors = []swtele.Neighbor{{LocalPort: "GigabitEthernet1/0/1", System: "core", Port: "Te1/0/1"}}
	}
	return d
}

func TestCompare(t *testing.T) {
	t.Parallel()
	prev := ledger.New("a", time.Unix(0, 0), []*swtele.Device{dev("192.0.2.1", true, "SN1", true), dev("192.0.2.2", true, "X", false)})
	cur := ledger.New("b", time.Unix(0, 0), []*swtele.Device{dev("192.0.2.1", false, "SN2", false), dev("192.0.2.3", true, "Y", false)})
	got := map[delta.Kind]int{}
	before := ledger.Manifest{Batch: "a", Devices: []string{"192.0.2.1", "192.0.2.2"}}
	after := ledger.Manifest{Batch: "b", Devices: []string{"192.0.2.1", "192.0.2.3"}}
	comparison := delta.Compare(delta.Batch{Ledger: prev, Manifest: before}, delta.Batch{Ledger: cur, Manifest: after}, nil, nil)
	if len(comparison.Gaps) != 2 || comparison.Gaps[0].Mgmt != "192.0.2.2" || comparison.Gaps[0].Batch != "b" || comparison.Gaps[0].Reason != "out_of_scope" {
		t.Fatalf("scope: %+v", comparison)
	}
	for _, c := range comparison.Changes {
		got[c.Kind]++
	}
	want := map[delta.Kind]int{delta.PortState: 1, delta.OpticsSwapped: 1, delta.Neighbor: 1}
	for k, n := range want {
		if got[k] != n {
			t.Errorf("%s = %d, want %d (all %v)", k, got[k], n, got)
		}
	}
	after.Refreshed = &ledger.Refreshed{Hosts: []string{"192.0.2.1"}, Failed: []string{"192.0.2.2"}, Dims: []evidence.Dimension{swtele.DimInterfaces}}
	focused := delta.Compare(delta.Batch{Ledger: prev, Manifest: before}, delta.Batch{Ledger: cur, Manifest: after}, []delta.Kind{delta.PortState}, map[string]bool{"192.0.2.1": true, "192.0.2.2": true})
	if len(focused.Gaps) != 1 || focused.Gaps[0].Reason != "observation_failed" || len(focused.Changes) != 1 || focused.Changes[0].Kind != delta.PortState {
		t.Fatalf("partial round: %+v", focused)
	}
	// A dimension that failed in one batch is not compared.
	broken := dev("192.0.2.1", true, "SN1", false)
	broken.Coverage = broken.Coverage.With(swtele.DimNeighbors, evidence.StatusFailed)
	for _, c := range delta.Device(dev("192.0.2.1", true, "SN1", true), broken) {
		if c.Kind == delta.Neighbor {
			t.Errorf("neighbor change from a failed dimension: %+v", c)
		}
	}
}

func TestMissingPortSamplesAreNotChanges(t *testing.T) {
	t.Parallel()
	before := dev("192.0.2.1", true, "S1", false)
	after := dev("192.0.2.1", true, "", false)
	port := before.Interfaces.All()[0]
	port.Speed = swtele.Some(uint64(1_000_000_000))
	after.Interfaces.All()[0].Oper = swtele.StateUnknown
	batch := func(name string, d *swtele.Device) delta.Batch {
		return delta.Batch{Ledger: ledger.New(name, d.Observed, []*swtele.Device{d}),
			Manifest: ledger.Manifest{Batch: name, Devices: []string{d.Identity.Mgmt.String()}}}
	}
	a, b := batch("a", before), batch("b", after)
	kinds := []delta.Kind{delta.PortState, delta.PortSpeed, delta.OpticsSwapped}
	for _, comparison := range []delta.Comparison{delta.Compare(a, b, kinds, nil), delta.Compare(b, a, kinds, nil)} {
		if len(comparison.Changes) != 0 || len(comparison.Gaps) != 3 {
			t.Fatalf("incomplete samples: %+v", comparison)
		}
		for _, g := range comparison.Gaps {
			if g.Batch != "b" || g.Reason != "missing_sample" || g.Key != port.Name {
				t.Fatalf("unattributed gap: %+v", g)
			}
		}
	}
	after.Interfaces.All()[0].Oper = swtele.StateStandby
	result := delta.Compare(a, b, []delta.Kind{delta.PortState, delta.PortSpeed}, nil)
	if len(result.Gaps) != 0 || len(result.Changes) != 1 || result.Changes[0].After != "standby" {
		t.Fatalf("standby transition: %+v", result)
	}
}

func TestPortAliasesAcrossBatches(t *testing.T) {
	t.Parallel()
	a, b := dev("192.0.2.1", true, "x", true), dev("192.0.2.1", true, "x", true)
	for _, d := range []*swtele.Device{a, b} {
		d.Observe(swtele.DimAggregates, evidence.StatusComplete)
	}
	b.Neighbors[0].LocalPort = "GE1/0/1"
	b.Neighbors[0].Port = "TenGigabitEthernet1/0/1"
	a.Aggregates = []swtele.Aggregate{{Name: "Po1", Members: []swtele.AggMember{{Port: "GigabitEthernet1/0/1", Selected: true}}}}
	b.Aggregates = []swtele.Aggregate{{Name: "Port-channel1", Members: []swtele.AggMember{{Port: "GE1/0/1", Selected: true}}}}
	if c := delta.Device(a, b); len(c) != 0 {
		t.Fatalf("port alias drift: %+v", c)
	}
}

func TestPeerDeltaRequiresSameVRFAndFamily(t *testing.T) {
	t.Parallel()
	a, b := dev("192.0.2.1", true, "", false), dev("192.0.2.1", true, "", false)
	for _, d := range []*swtele.Device{a, b} {
		d.Observe(swtele.DimBGP, evidence.StatusComplete)
	}
	a.L3.Peers = []swtele.Peer{{Proto: swtele.ProtoBGP, VRF: "blue", Family: "ipv6", Address: netip.MustParseAddr("2001:db8::1"), State: "Established"}}
	a.L3.PeerTables = []swtele.PeerTable{{Proto: swtele.ProtoBGP, VRF: "blue", Family: "ipv6"}}
	for _, tc := range []struct {
		vrf, family string
		want        int
	}{{"blue", "ipv4", 0}, {"red", "ipv6", 0}, {"blue", "ipv6", 1}} {
		b.L3.PeerTables = []swtele.PeerTable{{Proto: swtele.ProtoBGP, VRF: tc.vrf, Family: tc.family}}
		if len(delta.Device(a, b)) != tc.want || len(delta.Device(b, a)) != tc.want {
			t.Errorf("unexpected changes for %s/%s", tc.vrf, tc.family)
		}
	}
}

func TestDeviceScopeAndProcess(t *testing.T) {
	t.Parallel()
	a, b := dev("192.0.2.1", true, "", false), dev("192.0.2.1", true, "", false)
	for _, d := range []*swtele.Device{a, b} {
		d.Observe(swtele.DimOSPF, evidence.StatusComplete)
		for _, process := range []string{"10", "20"} {
			d.L3.Peers = append(d.L3.Peers, swtele.Peer{Proto: swtele.ProtoOSPF, Process: process, Address: netip.MustParseAddr("192.0.2.2"), State: "Full"})
		}
	}
	b.L3.Peers[0].State = "Down"
	if diff := delta.Device(a, b); len(diff) != 1 || diff[0].Kind != delta.Peer {
		t.Fatal(diff)
	}
	b.Identity.Labels = map[string]string{"view": "other"}
	if diff := delta.Device(a, b); len(diff) != 0 {
		t.Fatal(diff)
	}
}
