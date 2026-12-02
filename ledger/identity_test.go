package ledger_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/device"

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
