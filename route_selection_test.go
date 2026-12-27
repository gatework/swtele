package swtele_test

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
)

func candidateEntry(prefix string, protocol swtele.Protocol, hops ...swtele.NextHop) swtele.ForwardingEntry {
	return swtele.ForwardingEntry{Prefix: netip.MustParsePrefix(prefix), Protocol: protocol, Candidate: true, NextHops: hops}
}

func costHop(ip string, pre, metric uint64) swtele.NextHop {
	return swtele.NextHop{Action: "via", Address: netip.MustParseAddr(ip), Interface: "Ethernet1",
		Preference: swtele.Some(pre), Metric: swtele.Some(metric)}
}

func TestCandidatesFollowPrefixThenDirectPreferenceAndComparableMetric(t *testing.T) {
	t.Parallel()
	a := costHop("2001:db8:1::1", 110, 20)
	b := costHop("2001:db8:1::2", 110, 20)
	slow := costHop("2001:db8:1::3", 110, 80)
	standby := costHop("2001:db8:1::4", 150, 1)
	lan := swtele.NextHop{Action: "connected", Interface: "Ethernet3"}
	const subnet = "2001:db8::/64"
	igp := candidateEntry(subnet, swtele.ProtoOSPF, slow, a, b)
	direct := candidateEntry(subnet, "direct", lan)
	tbl := swtele.ForwardingTable{Family: "ipv6", Coverage: evidence.StatusComplete, Entries: []swtele.ForwardingEntry{
		candidateEntry("::/0", "direct", lan), candidateEntry(subnet, swtele.ProtoStatic, standby), igp,
	}}
	p := netip.MustParsePrefix(subnet)
	ip := netip.MustParseAddr("2001:db8::42")
	winners, source := tbl.LongestMatch(ip)
	if len(winners) != 1 || source != "rib" || !slices.Equal(winners[0].NextHops, []swtele.NextHop{a, b}) || swtele.RouteSelection(winners) != swtele.SelectionEqualCost {
		t.Fatalf("IPv6 host winner: %+v (%s)", winners, source)
	}
	if !slices.Equal(tbl.Entries[2].NextHops, []swtele.NextHop{slow, a, b}) {
		t.Fatal("election altered the archived table")
	}
	cover, more, _ := tbl.MatchPrefix(p)
	if len(cover) != 1 || len(more) != 0 || !slices.Equal(cover[0].NextHops, []swtele.NextHop{a, b}) {
		t.Fatalf("whole subnet: %+v, %+v", cover, more)
	}
	_, more, _ = tbl.MatchPrefix(netip.MustParsePrefix("2001:db8::/32"))
	if len(more) != 1 || !slices.Equal(more[0].NextHops, []swtele.NextHop{a, b}) {
		t.Fatalf("more specific subnet returned losing candidates: %+v", more)
	}
	tbl.Entries = append(tbl.Entries, direct)
	winners, _ = tbl.LongestMatch(ip)
	if len(winners) != 1 || !winners[0].Direct() || swtele.RouteSelection(winners) != swtele.SelectionCandidate {
		t.Fatalf("same-prefix direct failed: %+v", winners)
	}
	protoMissing := candidateEntry(subnet, "", lan)
	if !protoMissing.Direct() || candidateEntry(subnet, "static", lan).Direct() || candidateEntry(subnet, "", lan, a).Direct() {
		t.Fatal("interface-only static or mixed unknown type misclassified as direct")
	}
}

func TestCandidatesCannotOverrideActualSelectionOrInstallation(t *testing.T) {
	t.Parallel()
	const subnet = "203.0.113.0/24"
	ip := netip.MustParseAddr("203.0.113.11")
	a := costHop("198.51.100.1", 120, 200)
	b := costHop("198.51.100.2", 120, 20)
	actual := candidateEntry(subnet, "eigrp", a, b)
	actual.Candidate, actual.Selected = false, swtele.Some(true)
	direct := candidateEntry(subnet, "connected", swtele.NextHop{Action: "connected", Interface: "Ethernet2"})
	rejected := candidateEntry("203.0.113.11/32", "connected", direct.NextHops...)
	rejected.Selected = swtele.Some(false)
	for _, installed := range []bool{false, true} {
		tbl := swtele.ForwardingTable{Family: "ipv4", Coverage: evidence.StatusComplete, Entries: []swtele.ForwardingEntry{direct, rejected, actual}}
		if installed {
			tbl.Entries[2].Installed = swtele.Some(true)
		}
		got, _ := tbl.LongestMatch(ip)
		if len(got) != 1 || !slices.Equal(got[0].NextHops, []swtele.NextHop{a, b}) || swtele.RouteSelection(got) != "" {
			t.Fatalf("authoritative unequal-cost decision lost: %+v", got)
		}
	}
	rejected.Selected = swtele.Opt[bool]{}
	rejected.Installed = swtele.Some(false)
	if rejected.Eligible("fib") || rejected.Eligible("rib") {
		t.Fatal("negative installation promoted to candidate")
	}
}

func TestMissingOrIncomparableCostsPreserveAlternatives(t *testing.T) {
	t.Parallel()
	a := costHop("198.51.100.1", 100, 10)
	b := costHop("198.51.100.2", 100, 80)
	unknown := b
	unknown.Preference = swtele.Opt[uint64]{}
	unknownCost := b
	unknownCost.Metric = swtele.Opt[uint64]{}
	e1, e2 := a, b
	e1.Reported.Protocol, e2.Reported.Protocol = "O_ASE1", "O_ASE2"
	otherE2 := e2
	otherE2.Address = a.Address
	for _, tt := range []struct {
		name string
		p, q swtele.Protocol
		a, b swtele.NextHop
	}{
		{"different protocols", "rip", "ospf", a, b},
		{"BGP attributes absent", "bgp", "bgp", a, b},
		{"OSPF types differ", "ospf", "ospf", e1, e2},
		{"type 2 internal distance absent", "ospf", "ospf", e2, otherE2},
		{"missing distance", "ospf", "ospf", a, unknown},
		{"missing metric", "ospf", "ospf", a, unknownCost},
		{"legacy unknown metrics", "ospf", "ospf", swtele.NextHop{Action: "recursive", Address: a.Address}, swtele.NextHop{Action: "recursive", Address: b.Address}},
	} {
		const subnet = "203.0.113.0/24"
		tbl := swtele.ForwardingTable{Family: "ipv4", Coverage: evidence.StatusComplete, Entries: []swtele.ForwardingEntry{
			candidateEntry(subnet, tt.p, tt.a), candidateEntry(subnet, tt.q, tt.b),
		}}
		winners, _ := tbl.LongestMatch(netip.MustParseAddr("203.0.113.8"))
		if len(winners) != 2 || swtele.RouteSelection(winners) != swtele.SelectionIncomparable {
			t.Errorf("%s: %+v", tt.name, winners)
		}
	}
}
