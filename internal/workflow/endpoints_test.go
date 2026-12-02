package workflow_test

import (
	"fmt"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/overlay"
	"github.com/gatework/swtele/topology"
)

// BenchmarkFleet separates building a 16-switch fleet from querying it.
// Every switch has 32 observed ports. All 64 sessions share one access point.
func BenchmarkFleet(b *testing.B) {
	at := time.Unix(1, 0)
	ap := netip.MustParseAddr("203.0.113.10")
	var devices []*swtele.Device
	var ports []string
	for i := range 32 {
		ports = append(ports, fmt.Sprintf("Ethernet1/%d", i+1))
	}
	for i := range 16 {
		d := swtele.New(device.Device{Mgmt: netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)})}, at)
		for j, name := range ports {
			p := d.Interfaces.Ensure(name)
			p.Kind, p.Oper = swtele.KindPhysical, swtele.StateUp
			d.Neighbors = append(d.Neighbors, swtele.Neighbor{Protocol: "lldp", System: fmt.Sprintf("host-%d-%d", i, j), LocalPort: name, Port: "eth0"})
		}
		devices = append(devices, d)
	}
	devices[0].Neighbors[0].MgmtAddr = ap
	mac, _ := swtele.ParseMAC("0200.0000.0001")
	devices[0].L2.MACs = []swtele.MACEntry{{MAC: mac, Port: ports[0], VLAN: 10}}
	l := ledger.New("test", at, devices)
	g := topology.Build(l)
	x := locate.New(l, g, locate.Options{})
	ev := overlay.Evidence{Device: devices[0].Identity.Mgmt, Status: evidence.StatusComplete, At: at}
	snap := overlay.Snapshot{Kind: overlay.Wireless, Origin: "controller", APs: []overlay.AccessPoint{{Name: "ap", IP: ap, Evidence: ev}}}
	for i := range 64 {
		snap.Bindings = append(snap.Bindings, overlay.Binding{Evidence: ev, Scope: overlay.Scope{Origin: snap.Origin}, MAC: fmt.Sprintf("02:00:00:00:01:%02x", i), IP: netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)}), AP: "ap"})
	}
	b.Run("Ledger", func(b *testing.B) {
		for b.Loop() {
			ledger.New("test", at, devices)
		}
	})
	b.Run("Graph", func(b *testing.B) {
		for b.Loop() {
			topology.Build(l)
		}
	})
	b.Run("SingleMAC", func(b *testing.B) {
		for b.Loop() {
			x.Locate("0200.0000.0001")
		}
	})
	b.Run("AllPeers", func(b *testing.B) {
		for b.Loop() {
			for _, d := range devices {
				for _, port := range ports {
					if _, ok := g.Peer(d, port); !ok {
						b.Fatal(port)
					}
				}
			}
		}
	})
	b.Run("WirelessSessions", func(b *testing.B) {
		for b.Loop() {
			rows, err := overlay.EndpointObservations(b.Context(), l, g, locate.Options{}, []overlay.Snapshot{snap})
			if err != nil || len(rows) != 64 {
				b.Fatalf("got %d rows, %v", len(rows), err)
			}
		}
	})
}

func TestExternalHistoryKeepsScopesAndConflicts(t *testing.T) {
	at := time.Unix(1, 0)
	ip := netip.MustParseAddr("192.0.2.1")
	binding := func(origin, vrf string, vni int) overlay.Binding {
		return overlay.Binding{Scope: overlay.Scope{Origin: origin, VRF: vrf, VLAN: 10, VNI: vni}, Evidence: overlay.Evidence{At: at, Status: evidence.StatusComplete}, IP: ip, MAC: "02:00:00:00:00:01", AP: "ap"}
	}
	snaps := []overlay.Snapshot{{Kind: overlay.Wireless, Origin: "one", Bindings: []overlay.Binding{binding("one", "blue", 100), binding("one", "red", 200)}}, {Kind: overlay.Wireless, Origin: "two", Bindings: []overlay.Binding{binding("two", "blue", 300)}}}
	l := ledger.New("", at, nil)
	g := topology.Build(l)
	var previous []locate.Sighting
	for range 2 {
		rows, err := overlay.EndpointObservations(t.Context(), l, g, locate.Options{}, snaps)
		if err != nil || len(rows) != 2 || rows[0].VRF != "blue" || rows[1].VRF != "red" || rows[0].Level != "ambiguous" || rows[1].Level != "wireless_ap" || len(rows[0].Associations) != 2 || rows[0].Associations[0].Source != "one" || rows[0].Associations[1].VNI != 300 {
			t.Fatalf("external scopes %+v, %v", rows, err)
		}
		if previous != nil && !reflect.DeepEqual(previous, rows) {
			t.Fatal("source order changed the history")
		}
		previous = rows
		snaps[0], snaps[1] = snaps[1], snaps[0]
	}
}

func TestScopedViewPreservesAmbiguousManagedNeighbor(t *testing.T) {
	t.Parallel()
	at := time.Unix(1, 0)
	edge := swtele.New(device.Device{Name: "edge", Mgmt: netip.MustParseAddr("192.0.2.1")}, at)
	edge.Neighbors = []swtele.Neighbor{{Protocol: "lldp", LocalPort: "Ethernet1/1", System: "core"}}
	edge.Observe(swtele.DimNeighbors, evidence.StatusComplete)
	mac := swtele.MAC{2, 0, 0, 0, 0, 1}
	edge.L2.MACs = []swtele.MACEntry{{MAC: mac, VLAN: 10, Port: "Ethernet1/1"}}
	left := swtele.New(device.Device{Name: "core", Mgmt: netip.MustParseAddr("192.0.2.2")}, at)
	right := swtele.New(device.Device{Name: "core", Mgmt: netip.MustParseAddr("192.0.2.3")}, at)
	l := ledger.New("", at, []*swtele.Device{edge, left, right})
	v := (&workflow.View{Ledger: l, Graph: topology.Build(l)}).ForDevices([]*swtele.Device{edge}, nil)
	if peer, ok := v.Graph.Peer(edge, "Eth1/1"); !ok || !peer.Unobserved || peer.Device != nil {
		t.Fatalf("scoped peer lost managed identity: %+v", peer)
	}
	if got := v.Locate(mac.String(), locate.Options{}); got.Confidence != locate.Candidate || len(got.Access) != 0 {
		t.Fatalf("managed neighbor was reported as a terminal port: %+v", got)
	}
}
