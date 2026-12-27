package query_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/query"
)

func TestRoutePrefixesExactAndSpecificECMP(t *testing.T) {
	t.Parallel()
	d := routeDevice("192.0.2.1")
	direct := swtele.NextHop{Action: "connected", Interface: "Vlan5"}
	via := swtele.NextHop{Action: "via", Address: netip.MustParseAddr("198.51.100.1"), Interface: "Eth1"}
	drop := swtele.NextHop{Action: "discard"}
	parentA, parentB := routeEntry("203.0.113.0/24", direct), routeEntry("203.0.113.0/24", via)
	parentA.Protocol, parentB.Protocol = swtele.ProtoOSPF, swtele.ProtoStatic
	d.L3.Forwarding = []swtele.ForwardingTable{
		routeTable(d, "blue", "ipv4", routeEntry("203.0.113.64/26", drop), parentA, routeEntry("203.0.113.0/26", via),
			parentB, routeEntry("203.0.113.0/26", drop), routeEntry("0.0.0.0/0", via)),
		routeTable(d, "red", "ipv4", routeEntry("0.0.0.0/0", via)),
	}
	c := routeContext(d)
	lookup := func(cidr string) {
		p := netip.MustParsePrefix(cidr)
		rows := c.RoutePrefixes(c.Ledger.Devices(), p, "", time.Minute)
		if len(rows) != 2 {
			t.Fatalf("missing VRF: %+v", rows)
		}
		blue, red := rows[0], rows[1]
		if blue.Destination.String() != "203.0.113.0/24" || blue.VRF != "blue" || blue.Status != "exact" || blue.Source != "rib" || blue.Coverage != evidence.StatusComplete || !blue.ObservedAt.Equal(d.Observed) || blue.MoreSpecificCoverage != "partial" {
			t.Fatalf("wrong exact table: %+v", blue)
		}
		if blue.Covering == nil || len(blue.Covering.Choices) != 2 || blue.Covering.Choices[0].NextHop != direct || blue.Covering.Choices[0].Protocol != swtele.ProtoOSPF || blue.Covering.Choices[1].Protocol != swtele.ProtoStatic {
			t.Fatalf("exact prefix lost ECMP or invented an on-link destination: %+v", blue.Covering)
		}
		if len(blue.MoreSpecific) != 2 || blue.MoreSpecific[0].Prefix.String() != "203.0.113.0/26" || len(blue.MoreSpecific[0].Choices) != 2 || blue.MoreSpecific[0].Choices[0].NextHop != via || blue.MoreSpecific[0].Choices[1].NextHop != drop {
			t.Fatalf("distinct exceptions and ECMP: %+v", blue.MoreSpecific)
		}
		if red.VRF != "red" || red.Status != "covering" || red.Covering.Prefix.Bits() != 0 || red.MoreSpecificCoverage != "none" {
			t.Fatal(red)
		}
	}
	lookup("203.0.113.17/24")
	lookup("::ffff:203.0.113.17/120")
}

func TestRoutePrefixesOnlyMoreSpecificCoverage(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, family, target, status, union string
		prefixes                            []string
	}{
		{"ipv4 halves", "ipv4", "0.0.0.0/0", "more_specific", "full", []string{"128.0.0.0/1", "0.0.0.0/1", "192.0.2.1/32"}},
		{"ipv6 last address", "ipv6", "::/0", "more_specific", "full", []string{"8000::/1", "::/1", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"}},
		{"overlapping does not fill hole", "ipv4", "203.0.113.0/24", "more_specific", "partial", []string{"203.0.113.0/25", "203.0.113.0/26", "203.0.113.192/26"}},
		{"gap at start", "ipv6", "2001:db8::/126", "more_specific", "partial", []string{"2001:db8::2/127"}},
		{"ipv6 singleton cidr", "ipv6", "2001:db8::f/128", "exact", "none", []string{"2001:db8::f/128", "2001:db8::/64"}},
		{"ipv4 singleton cidr", "ipv4", "203.0.113.9/32", "covering", "none", []string{"203.0.113.0/24", "203.0.113.8/32"}},
		{"no route", "ipv4", "203.0.113.0/24", "no_match", "none", []string{"198.51.100.0/24"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d := routeDevice("192.0.2.2")
			var es []swtele.ForwardingEntry
			for _, p := range tt.prefixes {
				es = append(es, routeEntry(p, swtele.NextHop{Action: "discard"}))
			}
			d.L3.Forwarding = []swtele.ForwardingTable{routeTable(d, "default", tt.family, es...)}
			c := routeContext(d)
			rows := c.RoutePrefixes(c.Ledger.Devices(), netip.MustParsePrefix(tt.target), "default", time.Minute)
			if len(rows) != 1 || rows[0].Status != tt.status || rows[0].MoreSpecificCoverage != tt.union {
				t.Fatalf("unexpected range decision: %+v", rows)
			}
			if tt.status == "more_specific" && rows[0].Covering != nil {
				t.Fatal("invented single covering route")
			}
		})
	}
}

func TestRoutePrefixesMissingEvidence(t *testing.T) {
	t.Parallel()
	a, b := routeDevice("192.0.2.1"), routeDevice("192.0.2.2")
	a.L3.Forwarding = []swtele.ForwardingTable{routeTable(a, "blue", "ipv4", routeEntry("203.0.113.0/24", swtele.NextHop{Action: "local"}))}
	a.L3.Forwarding[0].ObservedAt = time.Time{}
	c := routeContext(a, b)
	target := netip.MustParsePrefix("203.0.113.0/25")
	for _, vrf := range []string{"blue", "missing"} {
		for _, row := range c.RoutePrefixes(c.Ledger.Devices(), target, vrf, time.Minute) {
			if row.Status != "unavailable" || row.MoreSpecificCoverage != "" || row.Source != "" || row.Reason == "" {
				t.Fatalf("missing scope or time became an empty table: %+v", row)
			}
		}
	}
	a.L3.Forwarding[0].Coverage = evidence.StatusPartial
	row := c.RoutePrefixes([]*swtele.Device{a}, target, "blue", time.Minute)[0]
	if row.Status != "unavailable" || row.Coverage != evidence.StatusPartial || row.Covering != nil || len(row.MoreSpecific) > 0 {
		t.Fatal(row)
	}
}

func TestCIDRCoveringChoiceUsesReportedNextHopForAdjacency(t *testing.T) {
	t.Parallel()
	local, remote := routeDevice("192.0.2.1"), routeDevice("192.0.2.2")
	next := netip.MustParseAddr("198.51.100.2")
	target := netip.MustParsePrefix("203.0.113.0/24")
	for _, d := range []*swtele.Device{local, remote} {
		for _, dim := range []evidence.Dimension{swtele.DimInterfaces, swtele.DimAddresses, swtele.DimOSPF} {
			d.Observe(dim, evidence.StatusComplete)
			d.Collect(dim, d.Observed)
		}
	}
	out := local.Interfaces.Ensure("Ethernet1/1")
	out.Kind = swtele.KindPhysical
	out.Addresses = []swtele.IfAddr{{Prefix: netip.MustParsePrefix("198.51.100.1/30")}}
	in := remote.Interfaces.Ensure("Ethernet1/2")
	in.Addresses = []swtele.IfAddr{{Prefix: netip.PrefixFrom(next, 30)}}
	local.L3.Peers = []swtele.Peer{
		{Proto: swtele.ProtoOSPF, Address: next, Interface: out.Name, Established: true, State: "Full"},
		{Proto: swtele.ProtoOSPF, Address: target.Addr(), Interface: out.Name, Established: true, State: "Full"},
	}
	via := swtele.NextHop{Action: "via", Interface: out.Name, Address: next}
	direct := swtele.NextHop{Action: "connected", Interface: out.Name}
	local.L3.Forwarding = []swtele.ForwardingTable{routeTable(local, "default", "ipv4", routeEntry("0.0.0.0/0", via, direct), routeEntry("203.0.113.128/25", via))}
	c := routeContext(local, remote)
	get := func() query.RoutePrefixRow {
		return c.RoutePrefixes([]*swtele.Device{local}, target, "default", time.Minute)[0]
	}
	row := get()
	if row.Covering == nil || len(row.Covering.Choices) != 2 || len(row.MoreSpecific) != 1 {
		t.Fatal(row)
	}
	a, b := row.Covering.Choices[0], row.Covering.Choices[1]
	if a.Egress == nil || a.Egress.NextHop != next || len(a.Egress.Owners) != 1 || a.Egress.Owners[0].Mgmt != remote.Identity.Mgmt ||
		len(a.Egress.Peers) != 1 || a.Egress.Peers[0].Address != next || len(a.Egress.Addresses) != 1 || len(a.PhysicalPorts) != 1 || a.PhysicalPorts[0].Name != out.Name {
		t.Fatalf("actual next hop and corresponding interface: %+v %+v", a, a.Egress)
	}
	if b.Egress == nil || b.Egress.NextHop.IsValid() || len(b.Egress.Peers) != 0 || len(b.PhysicalPorts) != 0 || row.MoreSpecific[0].Choices[0].Egress != nil {
		t.Fatalf("CIDR or exception treated as a host next hop: %+v %+v", b, row.MoreSpecific)
	}
	local.Collected[swtele.DimOSPF] = local.Observed.Add(-2 * time.Hour)
	remote.Collected[swtele.DimAddresses] = remote.Observed.Add(-2 * time.Hour)
	after := get().Covering.Choices[0]
	if len(after.Egress.Peers) != 0 || len(after.Egress.Owners) != 0 || after.NextHop != via {
		t.Fatalf("stale adjacency joined to route: %+v", after.Egress)
	}
}

func TestCIDRRecursiveChoicesKeepHostResolutionAndParallelBranches(t *testing.T) {
	t.Parallel()
	d := routeDevice("192.0.2.1")
	next := netip.MustParseAddr("198.51.100.2")
	first := swtele.NextHop{Action: "recursive", Address: next, VRF: "transit"}
	nextA := swtele.NextHop{Action: "via", Address: netip.MustParseAddr("192.0.2.2"), Interface: "Ethernet1/1"}
	nextB := swtele.NextHop{Action: "via", Address: netip.MustParseAddr("192.0.2.3"), Interface: "Ethernet1/2"}
	transfer := swtele.NextHop{Action: "lookup", VRF: "transit"}
	p := netip.MustParsePrefix("203.0.113.0/24")
	d.L3.Forwarding = []swtele.ForwardingTable{
		routeTable(d, "blue", "ipv4", routeEntry(p.String(), first, transfer)),
		routeTable(d, "transit", "ipv4", routeEntry("198.51.100.0/24", nextA, nextB), routeEntry(p.String(), swtele.NextHop{Action: "discard"})),
	}
	for _, n := range []string{nextA.Interface, nextB.Interface} {
		out := d.Interfaces.Ensure(n)
		out.Kind = swtele.KindPhysical
		out.VRF = "transit"
	}
	d.Observe(swtele.DimInterfaces, evidence.StatusComplete)
	d.Collect(swtele.DimInterfaces, d.Observed)
	c := routeContext(d)
	lookup := func() []query.RoutePrefixChoice {
		return c.RoutePrefixes([]*swtele.Device{d}, p, "blue", time.Minute)[0].Covering.Choices
	}
	got := lookup()
	if len(got) != 3 || got[2].NextHop != transfer || len(got[2].Resolution) != 0 || got[2].Egress != nil {
		t.Fatalf("invented host resolution for a prefix VRF lookup: %+v", got)
	}
	for i, hop := range []swtele.NextHop{nextA, nextB} {
		ch := got[i]
		if ch.NextHop != first || ch.Status != "matched" || len(ch.Resolution) != 1 || ch.Resolution[0].Address != next || ch.Resolution[0].NextHop != hop || ch.Resolution[0].VRF != "transit" || ch.LogicalPort != hop.Interface || ch.Egress.NextHop != hop.Address {
			t.Fatalf("wrong recursive ECMP branch: %+v", ch)
		}
	}
	d.L3.Forwarding[1].Entries[0].NextHops = []swtele.NextHop{first}
	if ch := lookup()[0]; ch.Status != "unresolved" || ch.Reason == "" || len(ch.Resolution) != 1 {
		t.Fatalf("recursive loop: %+v", ch)
	}
	d.L3.Forwarding[1].ObservedAt = d.Observed.Add(2 * time.Hour)
	if ch := lookup()[0]; ch.Status != "unresolved" || len(ch.Resolution) != 0 {
		t.Fatalf("stale nested table: %+v", ch)
	}
}
