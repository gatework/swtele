package query_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
)

func TestPointLookupAnswersOnlyObservedHostAndVRF(t *testing.T) {
	t.Parallel()
	d := routeDevice("192.0.2.1")
	ip := netip.MustParseAddr("198.51.100.101")
	hop := swtele.NextHop{Action: "connected", Interface: "Vlan8"}
	for _, s := range []string{"cef", "rib"} {
		mask := 32
		if s == "rib" {
			mask = 24
		}
		p := netip.PrefixFrom(ip, mask).Masked()
		d.L3.Lookups = append(d.L3.Lookups, swtele.RouteObservation{VRF: "blue", Source: s, Destination: ip, ObservedAt: d.Observed, Coverage: evidence.StatusComplete, Entry: routeEntry(p.String(), hop)})
	}
	q := routeContext(d)
	for _, vrf := range []string{"", "blue"} {
		rows := q.Routes(q.Ledger.Devices(), ip, vrf, time.Minute)
		if len(rows) != 1 || rows[0].Source != "rib_lookup" || rows[0].Prefix.Bits() != 24 || len(rows[0].PointLookups) != 2 || rows[0].Coverage.Complete() {
			t.Fatalf("host point evidence changed table coverage: %+v", rows)
		}
	}
	if row := q.Routes(q.Ledger.Devices(), ip, "red", time.Minute)[0]; row.Status != "unavailable" || len(row.PointLookups) != 0 {
		t.Fatal(row)
	}
	if row := q.Routes(q.Ledger.Devices(), ip.Next(), "blue", time.Minute)[0]; row.Status != "unavailable" {
		t.Fatal(row)
	}
	if row := q.RoutePrefixes(q.Ledger.Devices(), netip.PrefixFrom(ip, 32), "blue", time.Minute)[0]; row.Status != "unavailable" || row.Covering != nil {
		t.Fatal(row)
	}
}

func TestImplicitARPRequiresUniqueConnectedTable(t *testing.T) {
	t.Parallel()
	client, gw := routeDevice("192.0.2.1"), routeDevice("192.0.2.2")
	network := netip.MustParsePrefix("198.51.100.0/24")
	addr := netip.MustParseAddr("198.51.100.254")
	inside := client.Interfaces.Ensure("MGT0")
	mac := swtele.MAC{2, 1, 2, 3, 4, 5}
	pub := gw.Interfaces.Ensure("Vlan8")
	pub.MAC = mac
	pub.Addresses = []swtele.IfAddr{{Prefix: netip.PrefixFrom(addr, 24)}}
	client.L3.ARP = []swtele.ARPEntry{{IP: addr, MAC: mac, Interface: inside.Name}}
	connected := routeEntry(network.String(), swtele.NextHop{Action: "connected", Interface: inside.Name})
	def := routeEntry("0.0.0.0/0", swtele.NextHop{Action: "via", Interface: inside.Name, Address: addr})
	tab := routeTable(client, "mgt-vr", "ipv4", connected, def)
	client.L3.Forwarding = []swtele.ForwardingTable{tab}
	for _, d := range []*swtele.Device{client, gw} {
		for _, dim := range []evidence.Dimension{swtele.DimARP, swtele.DimAddresses, swtele.DimInterfaces} {
			d.Observe(dim, evidence.StatusComplete)
			d.Collect(dim, d.Observed)
		}
	}
	check := func(want int) {
		t.Helper()
		q := routeContext(client, gw)
		rows := q.RoutePrefixes([]*swtele.Device{client}, network, "mgt-vr", time.Minute)
		if len(rows) != 1 || len(rows[0].Gateways) != 1 || len(rows[0].Gateways[0].Owners) != want {
			t.Fatalf("unscoped ARP on named VRF: %+v", rows)
		}
	}
	check(1)
	tab.VRF = "another"
	client.L3.Forwarding = append(client.L3.Forwarding, tab)
	check(0)
}

func TestAdvertisingRouterCanDifferFromForwardingNextHop(t *testing.T) {
	t.Parallel()
	local, publisher, transit := routeDevice("192.0.2.1"), routeDevice("192.0.2.2"), routeDevice("192.0.2.3")
	ip := netip.MustParseAddr
	rid := ip("198.51.100.222")
	next, source := ip("198.51.100.3"), ip("198.51.100.2")
	for _, d := range []*swtele.Device{local, publisher, transit} {
		for _, dim := range []evidence.Dimension{swtele.DimOSPF, swtele.DimInterfaces, swtele.DimAddresses} {
			d.Observe(dim, evidence.StatusComplete)
			d.Collect(dim, d.Observed)
		}
		port := d.Interfaces.Ensure("Ethernet1")
		port.VRF, port.Kind = "blue", swtele.KindPhysical
	}
	publisher.Interfaces.Get("Ethernet1").Addresses = []swtele.IfAddr{{Prefix: netip.PrefixFrom(source, 24)}}
	transit.Interfaces.Get("Ethernet1").Addresses = []swtele.IfAddr{{Prefix: netip.PrefixFrom(next, 24)}}
	local.L3.Peers = []swtele.Peer{{Proto: swtele.ProtoOSPF, VRF: "blue", Family: "ipv4", RouterID: rid.String(), Address: source, Interface: "Ethernet1", Established: true}}
	hop := swtele.NextHop{Action: "via", Interface: "Ethernet1", Address: next, AdvertisingRouter: rid}
	e := routeEntry("203.0.113.0/24", hop)
	e.Protocol = swtele.ProtoOSPF
	local.L3.Forwarding = []swtele.ForwardingTable{routeTable(local, "blue", "ipv4", e)}
	q := routeContext(local, publisher, transit)
	devs := []*swtele.Device{local}
	match := q.RoutePrefixes(devs, e.Prefix, "blue", time.Minute)[0].Covering.Choices[0]
	if match.Publisher == nil || len(match.Publisher.Owners) != 1 || match.Publisher.Owners[0].Mgmt != publisher.Identity.Mgmt ||
		len(match.Egress.Owners) != 1 || match.Egress.Owners[0].Mgmt != transit.Identity.Mgmt {
		t.Fatalf("route publisher and next hop: %+v %+v", match.Publisher, match.Egress)
	}
	local.L3.Peers[0].Established = false
	row := q.Routes(devs, ip("203.0.113.7"), "blue", time.Minute)[0]
	if row.Publisher == nil || row.Publisher.RouterID != rid || len(row.Publisher.Owners) != 0 {
		t.Fatalf("unverified OSPF neighbor attributed: %+v", row.Publisher)
	}
}

func unselectedRoute(prefix string, proto swtele.Protocol, hops ...swtele.NextHop) swtele.ForwardingEntry {
	e := routeEntry(prefix, hops...)
	e.Candidate, e.Protocol, e.Selected = true, proto, swtele.Opt[bool]{}
	return e
}

func TestFreshPointObservationSupersedesCandidateElection(t *testing.T) {
	t.Parallel()
	d := routeDevice("192.0.2.1")
	dest := netip.MustParseAddr("203.0.113.99")
	p := netip.PrefixFrom(dest, 24).Masked()
	local := swtele.NextHop{Action: "connected", Interface: "Ethernet1"}
	d.Observe(swtele.DimInterfaces, evidence.StatusComplete)
	d.Collect(swtele.DimInterfaces, d.Observed)
	d.Interfaces.Ensure(local.Interface).Kind = swtele.KindPhysical
	obs := swtele.RouteObservation{VRF: "blue", Source: "cef", Destination: dest, ObservedAt: d.Observed,
		Coverage: evidence.StatusComplete, Entry: routeEntry("203.0.113.99/32", swtele.NextHop{Action: "discard"})}
	d.L3.Forwarding = []swtele.ForwardingTable{routeTable(d, "blue", "ipv4", unselectedRoute(p.String(), "direct", local))}
	for _, tt := range []struct {
		name, vrf      string
		age            time.Duration
		miss           bool
		source, status string
	}{
		{"actual FIB lookup", "blue", 0, false, "cef_lookup", "matched"},
		{"confirmed miss", "blue", 0, true, "cef_lookup", "no_match"},
		{"stale device lookup", "blue", 2 * time.Minute, false, "rib", "matched"},
		{"unrelated VRF", "red", 0, false, "rib", "matched"},
	} {
		point := obs
		point.VRF, point.ObservedAt = tt.vrf, d.Observed.Add(-tt.age)
		if tt.miss {
			point.Entry = swtele.ForwardingEntry{}
		}
		d.L3.Lookups = []swtele.RouteObservation{point}
		q := routeContext(d)
		row := q.Routes(q.Ledger.Devices(), dest, "blue", time.Minute)[0]
		if row.Source != tt.source || row.Status != tt.status || (row.Selection == swtele.SelectionCandidate) != (tt.source == "rib") {
			t.Errorf("%s: %+v", tt.name, row)
		}
	}
}

func TestRecursiveHostAndSubnetUseSameCandidateElection(t *testing.T) {
	t.Parallel()
	d := routeDevice("192.0.2.1")
	dest := netip.MustParseAddr("2001:db8::12")
	p := netip.PrefixFrom(dest, 64).Masked()
	n := swtele.NextHop{Action: "recursive", Address: netip.MustParseAddr("2001:db8:1::9"), VRF: "transport"}
	a := swtele.NextHop{Action: "via", Interface: "Ethernet1", Address: netip.MustParseAddr("2001:db8:2::1"), Preference: swtele.Some(uint64(100)), Metric: swtele.Some(uint64(4))}
	b := a
	b.Interface, b.Address = "Ethernet2", netip.MustParseAddr("2001:db8:2::2")
	high := a
	high.Interface, high.Metric = "Ethernet3", swtele.Some(uint64(8))
	d.L3.Forwarding = []swtele.ForwardingTable{
		routeTable(d, "blue", "ipv6", routeEntry(p.String(), n)),
		routeTable(d, n.VRF, "ipv6", unselectedRoute("2001:db8:1::/64", "ospf", high, a, b)),
	}
	q := routeContext(d)
	rows := q.Routes(q.Ledger.Devices(), dest, "blue", time.Minute)
	cidr := q.RoutePrefixes(q.Ledger.Devices(), p, "blue", time.Minute)[0]
	if len(rows) != 2 || cidr.Covering == nil || len(cidr.Covering.Choices) != 2 {
		t.Fatalf("recursive results: %+v %+v", rows, cidr)
	}
	for i, n := range []swtele.NextHop{a, b} {
		if len(rows[i].Resolution) != 1 || rows[i].Resolution[0].NextHop != n || rows[i].Resolution[0].Selection != swtele.SelectionEqualCost ||
			len(cidr.Covering.Choices[i].Resolution) != 1 || cidr.Covering.Choices[i].Resolution[0] != rows[i].Resolution[0] {
			t.Fatalf("recursive winner or selection provenance lost: %+v %+v", rows[i], cidr.Covering.Choices[i])
		}
	}
}

func TestSubnetGatewayRequiresObservedRoutes(t *testing.T) {
	t.Parallel()
	d := routeDevice("192.0.2.1")
	p := netip.MustParsePrefix("203.0.113.0/24")
	gw := netip.MustParseAddr("203.0.113.254")
	for _, candidateLink := range []bool{false, true} {
		for _, candidateDefault := range []bool{false, true} {
			link := routeEntry(p.String(), swtele.NextHop{Action: "connected", Interface: "mgmt0"})
			gateway := routeEntry("0.0.0.0/0", swtele.NextHop{Action: "via", Interface: "mgmt0", Address: gw})
			if candidateLink {
				link.Candidate, link.Selected = true, swtele.Opt[bool]{}
			}
			if candidateDefault {
				gateway.Candidate, gateway.Selected = true, swtele.Opt[bool]{}
			}
			d.L3.Forwarding = []swtele.ForwardingTable{routeTable(d, "mgmt", "ipv4", link, gateway)}
			q := routeContext(d)
			got := q.RoutePrefixes(q.Ledger.Devices(), p, "mgmt", time.Minute)[0]
			if got.Covering == nil || (len(got.Gateways) == 1) != (!candidateDefault && !candidateLink) {
				t.Fatalf("candidate used to assert gateway: direct=%t default=%t %+v", candidateLink, candidateDefault, got)
			}
		}
	}
}
