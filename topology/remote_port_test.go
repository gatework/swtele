package topology_test

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/topology"
)

func TestRemotePortMACOwnership(t *testing.T) {
	t.Parallel()
	at := time.Unix(1, 0)
	a := swtele.New(device.Device{Mgmt: netip.MustParseAddr("192.0.2.1")}, at)
	b := swtele.New(device.Device{Mgmt: netip.MustParseAddr("192.0.2.2")}, at)
	const id = "0200.0000.0011"
	a.Neighbors = []swtele.Neighbor{{LocalPort: "Eth1/1", MgmtAddr: b.Identity.Mgmt, Port: id, Protocol: "lldp"}}
	b.Neighbors = []swtele.Neighbor{{LocalPort: "mgmt0", MgmtAddr: a.Identity.Mgmt, Port: "Ethernet1/1", Protocol: "lldp"}}
	owner := b.Interfaces.Ensure("mgmt0")
	owner.Kind, owner.MAC = swtele.KindMgmt, mac(id)
	svi := b.Interfaces.Ensure("Vlan10")
	svi.Kind, svi.MAC = swtele.KindSVI, owner.MAC
	check := func(want string, confirmed bool) {
		t.Helper()
		l := ledger.New("remote", at, []*swtele.Device{a, b})
		g := topology.Build(l)
		for link := range g.LinksOn(a, "Ethernet1/1") {
			if link.Neighbor.LocalPort == "" {
				continue // A competing reverse advertisement is not the port ID under test.
			}
			if link.B.Port != want || g.Connected(a, b) != confirmed {
				t.Fatalf("got %q (%s), want port %q confirmed=%v", link.B.Port, link.State, want, confirmed)
			}
			return
		}
		t.Fatal("missing local advertisement")
	}
	// Swap reports to exercise both direct and indexed resolution.
	a.Neighbors = append(a.Neighbors, swtele.Neighbor{LocalPort: "Eth1/2", MgmtAddr: b.Identity.Mgmt, Port: "0200.0000.0022", Protocol: "lldp"})
	checkBoth := func(want string, confirmed bool) {
		t.Helper()
		for range 2 {
			check(want, confirmed)
			a.Neighbors[0], a.Neighbors[1] = a.Neighbors[1], a.Neighbors[0]
		}
	}
	checkBoth("mgmt0", true)
	for _, name := range []string{"Eth1/2", "Eth1/3"} {
		p := b.Interfaces.Ensure(name)
		p.Kind, p.MAC = swtele.KindPhysical, owner.MAC
		checkBoth(id, false)
	}
	a.Neighbors[0].Port = "0000-0000-0000"
	checkBoth("", false)
	a.Neighbors[0].Port = "0200.0000.0099"
	checkBoth("0200.0000.0099", false)
}

// Distribution switches can advertise MAC-form port IDs on every link.
// Build the ledger outside the timed loop to isolate graph construction.
func BenchmarkBuildRemotePortMAC(b *testing.B) {
	for _, size := range []int{1, 128, 512, 2048} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			at := time.Unix(1, 0)
			a := swtele.New(device.Device{Mgmt: netip.MustParseAddr("192.0.2.1")}, at)
			core := swtele.New(device.Device{Mgmt: netip.MustParseAddr("192.0.2.2")}, at)
			for n := range size {
				name := fmt.Sprintf("Eth1/%d", n+1)
				p := core.Interfaces.Ensure(name)
				p.Kind, p.MAC = swtele.KindPhysical, swtele.MAC{2, 0, 0, 0, byte(n >> 8), byte(n)}
				a.Neighbors = append(a.Neighbors, swtele.Neighbor{Protocol: "lldp", LocalPort: name, MgmtAddr: core.Identity.Mgmt, Port: p.MAC.String()})
			}
			l := ledger.New("remote", at, []*swtele.Device{a, core})
			b.ReportAllocs()
			for b.Loop() {
				if len(topology.Build(l).Links) != size {
					b.Fatal("missing links")
				}
			}
		})
	}
}
