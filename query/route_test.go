package query_test

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/query"
	"github.com/gatework/swtele/topology"
)

func routeDevice(ip string) *swtele.Device {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	return swtele.New(device.Device{Mgmt: netip.MustParseAddr(ip)}, at)
}

func routeContext(devs ...*swtele.Device) query.Context {
	l := ledger.New("b", devs[0].Observed, devs)
	return query.Context{Ledger: l, Graph: topology.Build(l)}
}

func routeEntry(prefix string, hops ...swtele.NextHop) swtele.ForwardingEntry {
	return swtele.ForwardingEntry{Prefix: netip.MustParsePrefix(prefix), Selected: swtele.Some(true), NextHops: hops}
}

func routeTable(d *swtele.Device, vrf, family string, entries ...swtele.ForwardingEntry) swtele.ForwardingTable {
	return swtele.ForwardingTable{VRF: vrf, Family: family, Coverage: evidence.StatusComplete, ObservedAt: d.Observed, Entries: entries}
}

func TestRoutesChooseByDeviceVRFAndFamily(t *testing.T) {
	t.Parallel()
	a, b := routeDevice("192.0.2.1"), routeDevice("192.0.2.2")
	drop := swtele.NextHop{Action: "discard"}
	local := swtele.NextHop{Action: "local", Interface: "Loopback0"}
	a.L3.Forwarding = []swtele.ForwardingTable{
		routeTable(a, "blue", "ipv4", routeEntry("0.0.0.0/0", drop), routeEntry("203.0.113.0/24", local, drop)),
		routeTable(a, "blue", "ipv6", routeEntry("2001:db8::/32", drop), routeEntry("2001:db8:2::/64", local, drop)),
		routeTable(a, "default", "ipv4", routeEntry("198.51.100.0/24", local)),
	}
	first := routeEntry("0.0.0.0/0", drop)
	first.Installed = swtele.Some(true)
	second := routeEntry("203.0.113.8/32", local)
	second.Installed = swtele.Some(false)
	b.L3.Forwarding = []swtele.ForwardingTable{routeTable(b, "", "ipv4", first, second)}
	c := routeContext(a, b)
	lookup := func(ip, vrf string) []query.RouteRow {
		return c.Routes(c.Ledger.Devices(), netip.MustParseAddr(ip), vrf, time.Minute)
	}
	rows := lookup("203.0.113.8", "")
	if len(rows) != 4 || rows[0].Prefix.Bits() != 24 || rows[1].Prefix != rows[0].Prefix || rows[0].Source != "rib" || rows[1].NextHop.Action != "discard" || rows[2].Status != "no_match" || rows[3].Source != "fib" || rows[3].Prefix.Bits() != 0 || rows[3].VRF != "default" {
		t.Fatalf("per-table longest match and ECMP: %+v", rows)
	}
	mapped := lookup("::ffff:203.0.113.8", "blue")
	if len(mapped) != 3 || mapped[0].Prefix != rows[0].Prefix || !mapped[0].Destination.Is4() {
		t.Fatalf("mapped IPv4: %+v", mapped)
	}
	rows = lookup("2001:db8::8", "blue")
	if len(rows) != 2 || rows[0].Prefix.Bits() != 32 || rows[1].Status != "unavailable" {
		t.Fatalf("IPv6: %+v", rows)
	}
	rows = lookup("2001:db8:2::8", "blue")
	if len(rows) != 3 || rows[0].Prefix.Bits() != 64 || rows[1].Prefix != rows[0].Prefix ||
		rows[0].NextHop.Action != "local" || rows[1].NextHop.Action != "discard" || rows[0].Source != "rib" || rows[2].Status != "unavailable" {
		t.Fatalf("IPv6 longest match with both equal-cost paths: %+v", rows)
	}
	rows = lookup("203.0.113.8", "default")
	if len(rows) != 2 || rows[0].Status != "no_match" || rows[1].Source != "fib" {
		t.Fatalf("default scope: %+v", rows)
	}
	a.L3.Forwarding[0].Coverage = evidence.StatusPartial
	rows = lookup("203.0.113.8", "blue")
	if rows[0].Status != "unavailable" || rows[0].Prefix.IsValid() || rows[0].Source != "" {
		t.Fatalf("partial: %+v", rows)
	}
}

func TestRoutesResolveRecursiveLookupAndStopAtLoop(t *testing.T) {
	t.Parallel()
	d := routeDevice("192.0.2.1")
	d.Collect(swtele.DimInterfaces, d.Observed)
	d.Observe(swtele.DimInterfaces, evidence.StatusComplete)
	target := netip.MustParseAddr("203.0.113.8")
	next := swtele.NextHop{Action: "recursive", Address: netip.MustParseAddr("198.51.100.3")}
	port := d.Interfaces.Ensure("Ethernet1/1")
	port.Kind = swtele.KindPhysical
	sub := d.Interfaces.Ensure("Ethernet1/1.10")
	sub.VRF = "green"
	d.L3.Forwarding = []swtele.ForwardingTable{
		routeTable(d, "blue", "ipv4", routeEntry("203.0.113.0/24", swtele.NextHop{Action: "lookup", VRF: "green"})),
		routeTable(d, "green", "ipv4", routeEntry("203.0.113.0/24", next), routeEntry("198.51.100.0/24", swtele.NextHop{Action: "connected", Interface: sub.Name})),
	}
	c := routeContext(d)
	lookup := func() query.RouteRow { return c.Routes(c.Ledger.Devices(), target, "blue", time.Minute)[0] }
	row := lookup()
	if row.Status != "matched" || len(row.Resolution) != 2 || row.Resolution[1].Address != next.Address || row.Prefix.String() != "203.0.113.0/24" || row.LogicalPort != sub.Name || len(row.PhysicalPorts) != 1 || row.PhysicalPorts[0].Name != port.Name {
		t.Fatalf("recursive egress: %+v", row)
	}
	d.L3.Forwarding[1].ObservedAt = d.Observed.Add(time.Hour)
	if row = lookup(); row.Status != "unresolved" || !row.Prefix.IsValid() || !strings.Contains(row.Reason, "窗口") {
		t.Fatal(row)
	}
	d.L3.Forwarding[1].ObservedAt = d.Observed
	d.L3.Forwarding[1].Entries[1].NextHops = []swtele.NextHop{next}
	if row = lookup(); row.Status != "unresolved" || !strings.Contains(row.Reason, "环路") {
		t.Fatal(row)
	}
	d.L3.Forwarding[1].Entries = nil
	if row = lookup(); row.Status != "unresolved" || row.Prefix.Bits() != 24 {
		t.Fatal(row)
	}
}

func TestRouteThroughSVIUsesScopedBindingsAndSelectedMembers(t *testing.T) {
	t.Parallel()
	a, b := routeDevice("192.0.2.1"), routeDevice("192.0.2.2")
	for _, dim := range []evidence.Dimension{swtele.DimInterfaces, swtele.DimAggregates, swtele.DimARP, swtele.DimMAC, swtele.DimNeighbors} {
		a.Observe(dim, evidence.StatusComplete)
		a.Collect(dim, a.Observed)
	}
	b.Observe(swtele.DimNeighbors, evidence.StatusComplete)
	b.Collect(swtele.DimNeighbors, b.Observed)
	svi := a.Interfaces.Ensure("Vlan10")
	svi.Kind, svi.VRF = swtele.KindSVI, "blue"
	group := a.Interfaces.Ensure("Port-channel1")
	group.Kind = swtele.KindAggregate
	a.Aggregates = []swtele.Aggregate{{Name: group.Name, Members: []swtele.AggMember{{Port: "Ethernet1/1", Selected: true}, {Port: "Ethernet1/2", Selected: false}}}}
	a.Neighbors = []swtele.Neighbor{{LocalPort: "Eth1/1", Protocol: "lldp", MgmtAddr: b.Identity.Mgmt, Port: "Eth1/3"}}
	b.Neighbors = []swtele.Neighbor{{LocalPort: "Eth1/3", Protocol: "lldp", MgmtAddr: a.Identity.Mgmt, Port: "Eth1/1"}}
	ip := netip.MustParseAddr("198.51.100.2")
	a.L3.Forwarding = []swtele.ForwardingTable{routeTable(a, "blue", "ipv4", routeEntry("203.0.113.0/24", swtele.NextHop{Action: "via", Address: ip, Interface: svi.Name}))}
	m := swtele.MAC{0x02, 1, 2, 3, 4, 5}
	a.L3.ARP = []swtele.ARPEntry{{IP: ip, Interface: svi.Name, MAC: m}, {IP: ip, VLAN: 20, VRF: "red", MAC: swtele.MAC{2, 9}}}
	a.L2.MACs = []swtele.MACEntry{{MAC: m, VLAN: 10, Port: group.Name}, {MAC: m, VLAN: 20, Port: "Ethernet1/8"}}
	lookup := func() query.RouteRow {
		c := routeContext(a, b)
		return c.Routes([]*swtele.Device{a}, netip.MustParseAddr("203.0.113.4"), "blue", time.Minute)[0]
	}
	row := lookup()
	if row.Status != "matched" || row.LogicalPort != svi.Name || len(row.PhysicalPorts) != 1 || row.PhysicalPorts[0].Name != "Ethernet1/1" || row.PhysicalPorts[0].NeighborMgmt != b.Identity.Mgmt {
		t.Fatalf("SVI member and cable: %+v", row)
	}
	b.Collected[swtele.DimNeighbors] = b.Observed.Add(-time.Hour)
	if row = lookup(); len(row.PhysicalPorts) != 1 || row.PhysicalPorts[0].Neighbor != "" {
		t.Fatalf("stale neighbor: %+v", row)
	}
	a.L2.MACs = append(a.L2.MACs, swtele.MACEntry{MAC: m, VLAN: 10, Port: "Ethernet1/8"})
	if row = lookup(); row.Status != "unresolved" || len(row.PhysicalPorts) != 0 {
		t.Fatalf("ambiguous FDB: %+v", row)
	}
	a.L2.MACs = a.L2.MACs[:1]
	// The vendor's numbered routed interface is independent of its VLAN.
	other := a.Interfaces.Ensure("IF21")
	other.Kind, other.VRF, other.VLANID = swtele.KindSVI, "blue", swtele.Some(10)
	a.Collect(swtele.DimAddresses, a.Observed)
	a.Observe(swtele.DimAddresses, evidence.StatusComplete)
	a.L3.Forwarding[0].Entries[0].NextHops[0].Interface = other.Name
	a.L3.ARP[0].Interface = other.Name
	if row = lookup(); row.Status != "matched" || row.LogicalPort != "IF21" {
		t.Fatalf("numbered SVI: %+v", row)
	}
	a.L3.ARP = a.L3.ARP[1:]
	if row = lookup(); row.Status != "unresolved" {
		t.Fatalf("borrowed ARP from other VRF: %+v", row)
	}
}

func TestRouteUsesExplicitEgressWhenVRFOnPortIsUnreported(t *testing.T) {
	t.Parallel()
	d := routeDevice("192.0.2.1")
	d.Observe(swtele.DimInterfaces, evidence.StatusComplete)
	d.Collect(swtele.DimInterfaces, d.Observed)
	out := d.Interfaces.Ensure("Ethernet1")
	out.Kind = swtele.KindPhysical
	dst := netip.MustParseAddr("203.0.113.8")
	d.L3.Forwarding = []swtele.ForwardingTable{routeTable(d, "trust", "ipv4", routeEntry("0.0.0.0/0", swtele.NextHop{Action: "via", Interface: out.Name, Address: netip.MustParseAddr("198.51.100.1")}))}
	c := routeContext(d)
	lookup := func() query.RouteRow { return c.Routes(c.Ledger.Devices(), dst, "trust", time.Minute)[0] }
	if row := lookup(); row.Status != "matched" || len(row.PhysicalPorts) != 1 || row.PhysicalPorts[0].Name != out.Name {
		t.Fatal(row)
	}
	out.VRF = "guest"
	if row := lookup(); row.Status != "unresolved" || len(row.PhysicalPorts) != 0 || !row.Prefix.IsValid() {
		t.Fatal(row)
	}
	d.Collected[swtele.DimInterfaces] = d.Observed.Add(-time.Hour)
	out.VRF = "trust"
	if row := lookup(); row.Status != "unresolved" || !strings.Contains(row.Reason, "窗口") {
		t.Fatal(row)
	}
}
