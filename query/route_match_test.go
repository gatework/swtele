package query_test

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
)

func TestRouteMatchesKeepTableScopeAndParallelChoices(t *testing.T) {
	t.Parallel()
	ip := netip.MustParseAddr("203.0.113.8")
	core, edge, owner := routeDevice("192.0.2.1"), routeDevice("192.0.2.2"), routeDevice("192.0.2.3")
	a := swtele.NextHop{Action: "via", Address: netip.MustParseAddr("198.51.100.1"), Interface: "Ethernet1/1"}
	b := swtele.NextHop{Action: "via", Address: netip.MustParseAddr("198.51.100.2"), Interface: "Ethernet1/2"}
	core.L3.Forwarding = []swtele.ForwardingTable{routeTable(core, "blue", "ipv4", routeEntry("203.0.113.0/24", a, b))}
	edge.L3.Forwarding = []swtele.ForwardingTable{routeTable(edge, "blue", "ipv4", routeEntry("0.0.0.0/0", a)),
		routeTable(edge, "red", "ipv4", routeEntry("0.0.0.0/0", b))}
	owner.L3.Forwarding = []swtele.ForwardingTable{routeTable(owner, "blue", "ipv4", routeEntry("203.0.113.0/24", swtele.NextHop{Action: "connected", Interface: "Vlan10"}))}
	port := owner.Interfaces.Ensure("Vlan10")
	port.VRF = "blue"
	port.Addresses = []swtele.IfAddr{{Prefix: netip.PrefixFrom(ip, 24)}}
	owner.Collect(swtele.DimAddresses, owner.Observed)
	owner.Observe(swtele.DimAddresses, evidence.StatusComplete)
	c := routeContext(core, edge, owner)
	result := c.MatchRoutes(c.Ledger.Devices(), ip, "", time.Minute)
	if len(result.Scopes) != 2 || len(result.Rows) != 1 {
		t.Fatalf("lost VRF or branches: %+v", result)
	}
	blue := result.Scopes[0]
	if blue.VRF != "blue" || blue.Prefix.Bits() != 24 || len(blue.Devices) != 1 || blue.Devices[0].Mgmt != owner.Identity.Mgmt ||
		len(blue.Interfaces) != 1 || blue.Interfaces[0].Interface != port.Name {
		t.Fatalf("specific prefix, interface ownership or both next hops missing: %+v", blue)
	}
	if red := result.Scopes[1]; red.VRF != "red" || !red.Deferred || red.Prefix.IsValid() || len(red.Devices) != 0 {
		t.Fatalf("scopes merged: %+v", red)
	}
	selected := c.MatchRoutes([]*swtele.Device{edge}, ip, "blue", time.Minute)
	if len(selected.Scopes) != 1 || selected.Scopes[0].Prefix.Bits() != 0 || len(selected.Scopes[0].Interfaces) != 0 {
		t.Fatalf("selected device answered from another table: %+v", selected)
	}
}

func TestRouteFocusDirectCandidatesKeepActualLongestDecision(t *testing.T) {
	t.Parallel()
	ip := netip.MustParseAddr("203.0.113.8")
	core, edge, other := routeDevice("192.0.2.1"), routeDevice("192.0.2.2"), routeDevice("192.0.2.3")
	direct := swtele.NextHop{Action: "connected", Interface: "Ethernet1/1"}
	drop := swtele.NextHop{Action: "discard"}
	via := swtele.NextHop{Action: "via", Address: netip.MustParseAddr("198.51.100.1"), Interface: "Ethernet1/2"}
	// The core's /32 takes precedence over the edge's directly attached /25.
	core.L3.Forwarding = []swtele.ForwardingTable{routeTable(core, "blue", "ipv4",
		routeEntry("203.0.113.0/24", direct), routeEntry("203.0.113.8/32", drop))}
	edge.L3.Forwarding = []swtele.ForwardingTable{routeTable(edge, "blue", "ipv4", routeEntry("203.0.113.0/25", direct, via))}
	other.L3.Forwarding = []swtele.ForwardingTable{
		routeTable(other, "blue", "ipv4", routeEntry("203.0.112.0/23", direct)),
		routeTable(other, "red", "ipv4", routeEntry("0.0.0.0/0", direct)),
		routeTable(other, "host", "ipv4", routeEntry("203.0.113.8/32", via)),
	}
	c := routeContext(core, edge, other)
	result := c.MatchRoutes(c.Ledger.Devices(), ip, "", time.Minute)
	if len(result.Scopes) != 3 || len(result.Rows) != 3 || result.Scopes[1].VRF != "host" || result.Scopes[2].VRF != "red" {
		t.Fatal(result)
	}
	blue := result.Scopes[0]
	if blue.VRF != "blue" || blue.Prefix.Bits() != 32 || len(blue.Devices) != 1 || blue.Devices[0].Mgmt != core.Identity.Mgmt ||
		len(blue.Devices[0].Choices) != 1 || blue.Devices[0].Choices[0].NextHop != drop {
		t.Fatalf("shorter direct network hid the host route: %+v", blue)
	}
	selected := c.MatchRoutes([]*swtele.Device{core}, ip, "", time.Minute)
	if len(selected.Rows) != 1 || selected.Rows[0].NextHop != drop || selected.Rows[0].Prefix.Bits() != 32 {
		t.Fatalf("direct net hid more specific discard: %+v", selected)
	}
}

func TestFocusPrefersDirectOnlyAtSameLength(t *testing.T) {
	t.Parallel()
	a, b := routeDevice("192.0.2.1"), routeDevice("192.0.2.2")
	ip := netip.MustParseAddr("203.0.113.8")
	direct := routeEntry("203.0.113.0/24", swtele.NextHop{Action: "connected", Interface: "Vlan10"})
	direct.Protocol = "connected"
	static := routeEntry("203.0.113.0/24", swtele.NextHop{Action: "connected", Interface: "Ethernet1", Preference: swtele.Some(uint64(1))})
	static.Protocol = swtele.ProtoStatic
	a.L3.Forwarding = []swtele.ForwardingTable{routeTable(a, "blue", "ipv4", static)}
	b.L3.Forwarding = []swtele.ForwardingTable{routeTable(b, "blue", "ipv4", direct)}
	c := routeContext(a, b)
	focused := c.MatchRoutes(c.Ledger.Devices(), ip, "blue", time.Minute)
	if len(focused.Rows) != 1 || focused.Rows[0].Mgmt != b.Identity.Mgmt {
		t.Fatalf("same-length connected protocol should be shown first: %+v", focused.Rows)
	}
	detailed := c.Routes(c.Ledger.Devices(), ip, "blue", time.Minute)
	if len(detailed) != 2 {
		t.Fatalf("independent device decisions lost: %+v", detailed)
	}
}

func TestRouteFocusKeepsAllExactOwnersAndMissingTable(t *testing.T) {
	t.Parallel()
	ip := netip.MustParseAddr("2001:db8::f")
	a, b, missing := routeDevice("192.0.2.1"), routeDevice("192.0.2.2"), routeDevice("192.0.2.3")
	for _, d := range []*swtele.Device{a, b, missing} {
		port := d.Interfaces.Ensure("lo0")
		port.VRF = "blue"
		port.Addresses = []swtele.IfAddr{{Prefix: netip.PrefixFrom(ip, 128)}}
		d.Collect(swtele.DimAddresses, d.Observed)
		d.Observe(swtele.DimAddresses, evidence.StatusComplete)
	}
	a.L3.Forwarding = []swtele.ForwardingTable{routeTable(a, "blue", "ipv6", routeEntry("2001:db8::f/128", swtele.NextHop{Action: "discard"}))}
	b.L3.Forwarding = []swtele.ForwardingTable{routeTable(b, "blue", "ipv6", routeEntry("2001:db8::/64", swtele.NextHop{Action: "connected", Interface: "lo0"}))}
	c := routeContext(a, b, missing)
	r := c.MatchRoutes(c.Ledger.Devices(), ip, "blue", time.Minute)
	scope := r.Scopes[0]
	if len(r.Scopes) != 1 || len(r.Rows) != 3 || scope.Prefix.IsValid() || len(scope.Interfaces) != 3 || len(scope.Devices) != 3 || scope.Unavailable != 1 ||
		r.Rows[0].NextHop.Action != "discard" || r.Rows[1].Prefix.Bits() != 64 || r.Rows[2].Status != "unavailable" {
		t.Fatalf("ambiguous owners, differing prefixes and unavailable evidence: %+v", r)
	}
	a.L3.Forwarding[0].ObservedAt = a.Observed.Add(-2 * time.Hour)
	r = c.MatchRoutes([]*swtele.Device{a}, ip, "blue", time.Minute)
	if len(r.Rows) != 1 || r.Rows[0].Status != "unavailable" || len(r.Scopes[0].Interfaces) != 1 {
		t.Fatalf("ownership joined to stale routing evidence: %+v", r)
	}
}

func BenchmarkRouteFocusWithOwner(b *testing.B) {
	ip := netip.MustParseAddr("203.0.113.8")
	direct := swtele.NextHop{Action: "connected", Interface: "Ethernet1/1"}
	var devices []*swtele.Device
	for i := range 240 {
		dev := routeDevice(fmt.Sprintf("192.0.2.%d", i+1))
		dev.L3.Forwarding = []swtele.ForwardingTable{routeTable(dev, "blue", "ipv4", routeEntry("203.0.113.0/24", direct))}
		port := dev.Interfaces.Ensure(direct.Interface)
		port.VRF = "blue"
		port.Kind = swtele.KindPhysical
		if i == 0 {
			port.Addresses = []swtele.IfAddr{{Prefix: netip.PrefixFrom(ip, 24)}}
		}
		for _, dim := range []evidence.Dimension{swtele.DimInterfaces, swtele.DimAddresses} {
			dev.Collect(dim, dev.Observed)
			dev.Observe(dim, evidence.StatusComplete)
		}
		devices = append(devices, dev)
	}
	c := routeContext(devices...)
	b.Run("focused", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if len(c.MatchRoutes(devices, ip, "", time.Minute).Rows) != 1 {
				b.Fatal("owner missing")
			}
		}
	})
	b.Run("detailed", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if len(c.Routes(devices, ip, "", time.Minute)) != len(devices) {
				b.Fatal("table missing")
			}
		}
	})
}
