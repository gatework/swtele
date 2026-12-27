package query_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/query"
)

func TestRouteCorrelatesResolvedAddressWithProtocolAndOwners(t *testing.T) {
	t.Parallel()
	a, b, anycast := routeDevice("192.0.2.1"), routeDevice("192.0.2.2"), routeDevice("192.0.2.3")
	at := a.Observed
	target, next := netip.MustParseAddr("203.0.113.8"), netip.MustParseAddr("198.51.100.2")
	out := a.Interfaces.Ensure("Ethernet1/1")
	out.VRF, out.Kind = "green", swtele.KindPhysical
	out.Addresses = []swtele.IfAddr{{Prefix: netip.MustParsePrefix("198.51.100.1/30")}, {Prefix: netip.MustParsePrefix("2001:db8::1/64")}}
	for _, d := range []*swtele.Device{a, b, anycast} {
		for _, dim := range []evidence.Dimension{swtele.DimInterfaces, swtele.DimAddresses, swtele.DimOSPF, swtele.DimBGP} {
			d.Observe(dim, evidence.StatusComplete)
			d.Collect(dim, at)
		}
		if d != a {
			for _, vrf := range []string{"green", "red"} {
				p := d.Interfaces.Ensure(vrf)
				p.VRF, p.Addresses = vrf, []swtele.IfAddr{{Prefix: netip.PrefixFrom(next, 30)}}
			}
		}
	}
	shared := b.Interfaces.Get("green")
	shared.Addresses = append(shared.Addresses, shared.Addresses[0], swtele.IfAddr{Prefix: netip.PrefixFrom(next, 32)})
	a.L3.Forwarding = []swtele.ForwardingTable{
		routeTable(a, "blue", "ipv4", routeEntry("203.0.113.0/24", swtele.NextHop{Action: "recursive", Address: next, VRF: "green"})),
		routeTable(a, "green", "ipv4", routeEntry("198.51.100.0/30", swtele.NextHop{Action: "connected", Interface: out.Name})),
	}
	a.L3.Peers = []swtele.Peer{
		{Proto: swtele.ProtoOSPF, RouterID: "192.0.2.99", Interface: out.Name, Address: next, State: "Full", Established: true},
		{Proto: swtele.ProtoBGP, VRF: "green", Family: "ipv4 unicast", Address: next, State: "Established", Established: true},
		{Proto: swtele.ProtoOSPF, VRF: "green", RouterID: next.String(), Address: netip.MustParseAddr("198.51.100.3"), Established: true},
		{Proto: swtele.ProtoOSPF, VRF: "green", Address: next, Interface: "Ethernet1/2", Established: true},
		{Proto: swtele.ProtoBGP, VRF: "green", Address: next, State: "Idle"},
		{Proto: swtele.ProtoBGP, VRF: "blue", Address: next, Established: true},
		{Proto: swtele.ProtoBGP, VRF: "green", Family: "l2vpn evpn", Address: next, Established: true},
	}
	q := routeContext(a, b, anycast)
	lookup := func() query.RouteRow { return q.Routes([]*swtele.Device{a}, target, "blue", 30*time.Minute)[0] }
	row := lookup()
	e := row.Egress
	if row.Status != "matched" || row.VRF != "blue" || e == nil || e.VRF != "green" || e.NextHop != next ||
		len(e.Addresses) != 1 || e.Addresses[0] != out.Addresses[0].Prefix ||
		len(e.Peers) != 2 || e.Peers[0].VRF != "green" || !e.Peers[0].ObservedAt.Equal(at) || e.Peers[1].Proto != swtele.ProtoBGP ||
		len(e.Owners) != 3 || e.Owners[0].Mgmt != b.Identity.Mgmt || e.Owners[1].Address.Bits() != 32 || e.Owners[2].Mgmt != anycast.Identity.Mgmt ||
		e.Owners[0].Interface != "green" || e.Owners[0].Address != netip.PrefixFrom(next, 30) ||
		!e.AddressesAt.Equal(at) || len(row.PhysicalPorts) != 1 || row.PhysicalPorts[0].Neighbor != "" {
		t.Fatalf("route and endpoint evidence: %+v, egress=%+v", row, e)
	}
	// Each source is within 30 minutes of the route, but the local IP and
	// these newer peer/remote IP samples cannot be joined across 40 minutes.
	a.Collect(swtele.DimAddresses, at.Add(-20*time.Minute))
	a.Collected[swtele.DimBGP] = at.Add(20 * time.Minute)
	b.Collected[swtele.DimAddresses] = at.Add(20 * time.Minute)
	e = lookup().Egress
	if len(e.Peers) != 1 || e.Peers[0].Proto != swtele.ProtoOSPF || len(e.Owners) != 1 || e.Owners[0].Mgmt != anycast.Identity.Mgmt {
		t.Fatalf("joined incompatible observation windows: %+v", e)
	}
	a.Observe(swtele.DimOSPF, evidence.StatusFailed)
	a.Observe(swtele.DimBGP, evidence.StatusFailed)
	if row = lookup(); row.Status != "matched" || len(row.Egress.Peers) != 0 {
		t.Fatalf("missing peer evidence changed routing decision: %+v", row)
	}
}

func TestRouteLinkLocalOwnerRequiresReciprocalMatchingLink(t *testing.T) {
	t.Parallel()
	a, b, other := routeDevice("192.0.2.1"), routeDevice("192.0.2.2"), routeDevice("192.0.2.3")
	next := netip.MustParseAddr("fe80::2")
	for _, d := range []*swtele.Device{a, b, other} {
		for _, dim := range []evidence.Dimension{swtele.DimInterfaces, swtele.DimAddresses, swtele.DimBGP, swtele.DimNeighbors} {
			d.Observe(dim, evidence.StatusComplete)
			d.Collect(dim, a.Observed)
		}
		p := d.Interfaces.Ensure("Ethernet1/1")
		p.Kind = swtele.KindPhysical
		if d != a {
			p.Addresses = []swtele.IfAddr{{Prefix: netip.PrefixFrom(next, 64)}}
		}
	}
	a.Identity.Name, b.Identity.Name = "a", "b"
	a.Neighbors = []swtele.Neighbor{{System: "b", LocalPort: "Ethernet1/1", Port: "Ethernet1/1", Protocol: "lldp"}}
	b.Neighbors = []swtele.Neighbor{{System: "a", LocalPort: "Ethernet1/1", Port: "Ethernet1/1", Protocol: "lldp"}}
	a.L3.Forwarding = []swtele.ForwardingTable{routeTable(a, "", "ipv6", routeEntry("2001:db8::/32",
		swtele.NextHop{Action: "via", Address: next, Interface: "Ethernet1/1"}))}
	a.L3.Peers = []swtele.Peer{
		{Proto: swtele.ProtoBGP, Family: "ipv6", Address: next, Established: true},
		{Proto: swtele.ProtoBGP, Family: "ipv6", Address: next, Interface: "Ethernet1/1", Established: true},
	}
	lookup := func() *query.RouteEgress {
		q := routeContext(a, b, other)
		return q.Routes([]*swtele.Device{a}, netip.MustParseAddr("2001:db8::1"), "default", time.Minute)[0].Egress
	}
	e := lookup()
	if len(e.Peers) != 1 || e.Peers[0].Interface == "" || len(e.Owners) != 1 || e.Owners[0].Mgmt != b.Identity.Mgmt {
		t.Fatalf("link-local evidence: %+v", e)
	}
	b.Interfaces.Get("Ethernet1/1").VRF = "transit"
	if e = lookup(); len(e.Owners) != 1 || e.Owners[0].VRF != "transit" {
		t.Fatalf("link-local interface in a differently named VRF: %+v", e)
	}
	b.Neighbors = nil
	if e = lookup(); len(e.Owners) != 0 || len(e.Peers) != 1 {
		t.Fatalf("link-local address leaked across interfaces: %+v", e)
	}
}

func TestRouteNextHopInDifferentlyNamedVRF(t *testing.T) {
	t.Parallel()
	a, b := routeDevice("192.0.2.1"), routeDevice("192.0.2.2")
	a.Identity.Name, b.Identity.Name = "a", "b"
	for _, d := range []*swtele.Device{a, b} {
		for _, dim := range []evidence.Dimension{swtele.DimInterfaces, swtele.DimAddresses, swtele.DimAggregates, swtele.DimNeighbors} {
			d.Observe(dim, evidence.StatusComplete)
			d.Collect(dim, a.Observed)
		}
	}
	next := netip.MustParseAddr("198.51.100.2")
	target := netip.MustParseAddr("203.0.113.2")
	out := a.Interfaces.Ensure("Ethernet1/1")
	out.Kind, out.VRF = swtele.KindPhysical, "local-blue"
	b.Interfaces.Ensure("Ethernet1/9").Kind = swtele.KindPhysical
	bundle := b.Interfaces.Ensure("Port-channel2")
	bundle.Kind, bundle.VRF = swtele.KindAggregate, "remote-green"
	bundle.Addresses = []swtele.IfAddr{{Prefix: netip.PrefixFrom(next, 30)}}
	b.Aggregates = []swtele.Aggregate{{Name: bundle.Name, Members: []swtele.AggMember{{Port: "Ethernet1/9", Selected: true}}}}
	duplicate := b.Interfaces.Ensure("Loopback3")
	duplicate.VRF, duplicate.Addresses = "other-tenant", bundle.Addresses
	a.Neighbors = []swtele.Neighbor{{System: "b", LocalPort: out.Name, Port: "Ethernet1/9", Protocol: "lldp"}}
	b.Neighbors = []swtele.Neighbor{{System: "a", LocalPort: "Ethernet1/9", Port: out.Name, Protocol: "lldp"}}
	a.L3.Forwarding = []swtele.ForwardingTable{routeTable(a, "local-blue", "ipv4", routeEntry("203.0.113.0/24",
		swtele.NextHop{Action: "via", Address: next, Interface: out.Name}))}
	lookup := func() []query.RouteOwner {
		q := routeContext(a, b)
		return q.Routes([]*swtele.Device{a}, target, "local-blue", time.Minute)[0].Egress.Owners
	}
	if owners := lookup(); len(owners) != 1 || owners[0].VRF != bundle.VRF || owners[0].Interface != bundle.Name {
		t.Fatalf("expected only the observed remote LAG, got %+v", owners)
	}
	b.Collected[swtele.DimNeighbors] = a.Observed.Add(2 * time.Minute)
	if owners := lookup(); len(owners) != 0 {
		t.Fatalf("stale reciprocal adjacency: %+v", owners)
	}
	b.Collected[swtele.DimNeighbors] = a.Observed
	b.Aggregates[0].Members[0].Selected = false
	if owners := lookup(); len(owners) != 0 {
		t.Fatalf("unselected remote LAG member: %+v", owners)
	}
	b.Aggregates[0].Members[0].Selected = true
	b.Neighbors = nil
	if owners := lookup(); len(owners) != 0 {
		t.Fatalf("one-sided adjacency: %+v", owners)
	}
}

func TestRouteIPv4SubnetBoundary(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, target, address, route, proto, kind string
	}{
		{"device host route for network", "192.0.2.0", "192.0.2.1/24", "192.0.2.0/32", "connected", "network"},
		{"ordinary connected network", "192.0.2.128", "192.0.2.129/26", "192.0.2.128/26", "", "network"},
		{"directed broadcast", "192.0.2.191", "192.0.2.129/26", "192.0.2.191/32", "connected", "directed_broadcast"},
		{"zero octet inside supernet", "192.0.3.0", "192.0.2.1/23", "192.0.2.0/23", "connected", ""},
		{"point to point", "192.0.2.0", "192.0.2.1/31", "192.0.2.0/31", "connected", ""},
		{"IPv4 host", "192.0.2.0", "192.0.2.0/32", "192.0.2.0/32", "connected", ""},
		{"interface address", "192.0.2.0", "192.0.2.0/24", "192.0.2.0/32", "connected", ""},
		{"static host route", "192.0.2.0", "192.0.2.1/24", "192.0.2.0/32", "static", ""},
		{"unknown host route protocol", "192.0.2.0", "192.0.2.1/24", "192.0.2.0/32", "", ""},
		{"different subnet mask", "192.0.2.0", "192.0.2.1/25", "192.0.2.0/24", "connected", ""},
		{"IPv6 has no IPv4 broadcast", "2001:db8::", "2001:db8::1/64", "2001:db8::/64", "connected", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d := routeDevice("198.51.100.1")
			target := netip.MustParseAddr(tc.target)
			p := d.Interfaces.Ensure("Ethernet1/1")
			p.Kind, p.VRF = swtele.KindPhysical, "blue"
			p.Addresses = []swtele.IfAddr{{Prefix: netip.MustParsePrefix(tc.address)}}
			for _, dim := range []evidence.Dimension{swtele.DimInterfaces, swtele.DimAddresses} {
				d.Observe(dim, evidence.StatusComplete)
				d.Collect(dim, d.Observed)
			}
			entry := routeEntry(tc.route, swtele.NextHop{Action: "connected", Interface: p.Name})
			entry.Protocol = swtele.Protocol(tc.proto)
			d.L3.Forwarding = []swtele.ForwardingTable{routeTable(d, "blue", swtele.RouteFamily(target), entry)}
			lookup := func() query.RouteRow {
				return routeContext(d).Routes([]*swtele.Device{d}, target, "blue", time.Minute)[0]
			}
			row := lookup()
			if row.Status != "matched" || row.Prefix != entry.Prefix || row.LogicalPort != p.Name {
				t.Fatalf("routing decision changed: %+v", row)
			}
			if tc.kind == "" {
				if row.SubnetBoundary != nil || len(row.PhysicalPorts) != 1 {
					t.Fatalf("normal host misclassified: %+v", row)
				}
				return
			}
			b := row.SubnetBoundary
			if b == nil || b.Kind != tc.kind || b.InterfaceAddress != p.Addresses[0].Prefix || b.ObservedAt != d.Observed ||
				len(row.PhysicalPorts) != 0 || row.Egress == nil || row.Egress.NextHop.IsValid() {
				t.Fatalf("incorrect address role or L2 resolution: %+v", row)
			}
			d.Collected[swtele.DimAddresses] = d.Observed.Add(2 * time.Minute)
			if lookup().SubnetBoundary != nil {
				t.Fatal("stale interface address confirmed subnet boundary")
			}
			d.Collected[swtele.DimAddresses] = d.Observed
			d.Observe(swtele.DimAddresses, evidence.StatusPartial)
			if lookup().SubnetBoundary != nil {
				t.Fatal("partial interface addressing confirmed subnet boundary")
			}
			d.Observe(swtele.DimAddresses, evidence.StatusComplete)
			p.VRF = "red"
			if lookup().SubnetBoundary != nil {
				t.Fatal("interface address from different VRF confirmed subnet boundary")
			}
		})
	}
}

func TestRouteSubnetBoundaryDoesNotResolveAnARPHost(t *testing.T) {
	t.Parallel()
	d := routeDevice("198.51.100.1")
	base := netip.MustParseAddr("192.0.2.0")
	svi := d.Interfaces.Ensure("Vlan10")
	svi.Kind = swtele.KindSVI
	svi.Addresses = []swtele.IfAddr{{Prefix: netip.MustParsePrefix("192.0.2.1/24")}}
	port := d.Interfaces.Ensure("Ethernet1/1")
	port.Kind = swtele.KindPhysical
	mac := swtele.MAC{2, 1, 2, 3, 4, 5}
	d.L3.ARP = []swtele.ARPEntry{{IP: base, Interface: svi.Name, MAC: mac}}
	d.L2.MACs = []swtele.MACEntry{{MAC: mac, VLAN: 10, Port: port.Name}}
	for _, dim := range []evidence.Dimension{swtele.DimInterfaces, swtele.DimAddresses, swtele.DimARP, swtele.DimMAC} {
		d.Observe(dim, evidence.StatusComplete)
		d.Collect(dim, d.Observed)
	}
	direct := routeEntry("192.0.2.0/32", swtele.NextHop{Action: "connected", Interface: svi.Name})
	direct.Protocol = "connected"
	d.L3.Forwarding = []swtele.ForwardingTable{routeTable(d, "", "ipv4", direct,
		routeEntry("203.0.113.0/24", swtele.NextHop{Action: "recursive", Address: base}),
		routeEntry("203.0.113.9/32", swtele.NextHop{Action: "via", Address: base, Interface: svi.Name}),
	)}
	c := routeContext(d)
	lookup := func(ip string) query.RouteRow {
		return c.Routes(c.Ledger.Devices(), netip.MustParseAddr(ip), "default", time.Minute)[0]
	}
	if row := lookup(base.String()); row.Status != "matched" || row.SubnetBoundary == nil || len(row.PhysicalPorts) != 0 {
		t.Fatalf("resolved an ARP record for the subnet address: %+v", row)
	}
	for _, ip := range []string{"203.0.113.8", "203.0.113.9"} {
		row := lookup(ip)
		if row.SubnetBoundary != nil || row.Egress == nil || row.Egress.NextHop != base || len(row.PhysicalPorts) != 1 {
			t.Fatalf("mistook forwarding next hop for the queried subnet boundary: %+v", row)
		}
	}
}

func TestReportedDirectNextHopIsSeparateFromARPResolution(t *testing.T) {
	t.Parallel()
	d := routeDevice("198.51.100.1")
	for _, dim := range []evidence.Dimension{swtele.DimAddresses, swtele.DimInterfaces, swtele.DimARP, swtele.DimMAC} {
		d.Observe(dim, evidence.StatusComplete)
		d.Collect(dim, d.Observed)
	}
	target, local := netip.MustParseAddr("192.0.2.101"), netip.MustParseAddr("192.0.2.1")
	svi := d.Interfaces.Ensure("Vlan-interface8")
	svi.Kind, svi.Addresses = swtele.KindSVI, []swtele.IfAddr{{Prefix: netip.PrefixFrom(local, 24)}}
	for i, binding := range []struct {
		ip   netip.Addr
		port string
	}{{target, "Ethernet1/1"}, {local, "Ethernet1/2"}} {
		p := d.Interfaces.Ensure(binding.port)
		p.Kind = swtele.KindPhysical
		mac := swtele.MAC{2, 0, 0, 0, 0, byte(i + 1)}
		d.L3.ARP = append(d.L3.ARP, swtele.ARPEntry{IP: binding.ip, MAC: mac, Interface: svi.Name, VLAN: 8})
		d.L2.MACs = append(d.L2.MACs, swtele.MACEntry{MAC: mac, Port: p.Name, VLAN: 8})
	}
	report := swtele.ReportedRouteFields{Protocol: "Direct", NextHop: local.String(), Interface: "Vlan8"}
	hop := swtele.NextHop{Reported: report, Action: "connected", Interface: svi.Name}
	d.L3.Forwarding = []swtele.ForwardingTable{routeTable(d, "", "ipv4", routeEntry("192.0.2.0/24", hop))}
	q := routeContext(d)
	row := q.Routes(q.Ledger.Devices(), target, "default", time.Minute)[0]
	if row.NextHop.Reported != report || row.Egress == nil || row.Egress.NextHop != target || len(row.PhysicalPorts) != 1 || row.PhysicalPorts[0].Name != "Ethernet1/1" {
		t.Fatalf("source columns changed connected host resolution: %+v", row)
	}
}
