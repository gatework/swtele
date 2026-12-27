package ledger_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
)

func TestRemoteRequiresConsistentUniqueIdentity(t *testing.T) {
	t.Parallel()
	makeDevice := func(name, ip string) *swtele.Device {
		return swtele.New(device.Device{Name: name, Mgmt: netip.MustParseAddr(ip)}, time.Time{})
	}
	east := makeDevice("edge.east.example", "192.0.2.1")
	west := makeDevice("edge.west.example", "192.0.2.2")
	short := makeDevice("core", "192.0.2.3")
	shared := swtele.MAC{2, 1, 2, 3, 4, 5}
	sharedIP := netip.MustParsePrefix("198.51.100.1/24")
	for _, d := range []*swtele.Device{east, west} {
		i := d.Interfaces.Ensure("Vlan10")
		i.MAC, i.Addresses = shared, []swtele.IfAddr{{Prefix: sharedIP}}
	}
	l := ledger.New("x", time.Time{}, []*swtele.Device{west, short, east})
	if l.Device("edge") != nil || l.Owner(shared) != nil || l.Device("EDGE.WEST.EXAMPLE.(SERIAL)") != west || l.Device("edge.unknown") != nil {
		t.Fatal("ambiguous identifiers must not select a device; qualified names retain their domain")
	}
	for _, tc := range []struct {
		n    swtele.Neighbor
		want *swtele.Device
	}{
		{swtele.Neighbor{ChassisMAC: shared}, nil},
		{swtele.Neighbor{MgmtAddr: sharedIP.Addr()}, nil},
		{swtele.Neighbor{System: "edge", MgmtAddr: netip.MustParseAddr("169.254.2.1")}, nil},
		{swtele.Neighbor{System: "edge.west.example", ChassisMAC: shared}, west},
		{swtele.Neighbor{System: "edge", ChassisMAC: shared, MgmtAddr: east.Identity.Mgmt}, east},
		{swtele.Neighbor{System: "core.example"}, short},
		{swtele.Neighbor{System: "core", ChassisMAC: shared}, nil},
		{swtele.Neighbor{System: "edge.west.example", MgmtAddr: east.Identity.Mgmt}, nil},
	} {
		if got := l.Remote(tc.n); got != tc.want {
			t.Errorf("neighbor %+v matched %p, want %p", tc.n, got, tc.want)
		}
	}
}

func TestRuntimeInventoryIndexesOnlyObservedDevices(t *testing.T) {
	t.Parallel()
	core := swtele.New(device.Device{Name: "core", Mgmt: netip.MustParseAddr("192.0.2.1")}, time.Time{})
	leaf := swtele.New(device.Device{Name: "leaf", Mgmt: netip.MustParseAddr("192.0.2.2")}, time.Time{})
	missing := device.Device{Name: "absent", Mgmt: netip.MustParseAddr("192.0.2.3")}
	peer := swtele.Neighbor{System: "leaf", MgmtAddr: leaf.Identity.Mgmt, Platform: "Example9000"}
	core.Neighbors = []swtele.Neighbor{peer}
	host := netip.MustParseAddr("198.51.100.5")
	leaf.L3.ARP = []swtele.ARPEntry{{IP: host}}
	l := ledger.NewWithInventory("runtime", time.Time{}, []*swtele.Device{core, leaf}, []device.Device{core.Identity, leaf.Identity, missing})
	found := l.ViewOf(leaf)
	if found.System.Model != peer.Platform || l.Remote(peer) != found || len(l.ARP(host)) != 1 || l.ARP(host)[0].Device != found {
		t.Fatal("model inference, neighbor and address indexes must use the same observation")
	}
	absent := swtele.Neighbor{System: missing.Name, MgmtAddr: missing.Mgmt}
	if !l.KnownNeighbor(absent) || l.Remote(absent) != nil || l.Len() != 2 {
		t.Fatal("an inventory identity without an observation must stay outside the model")
	}
}
