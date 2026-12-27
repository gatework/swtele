package swtele_test

import (
	"net/netip"
	"testing"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
)

func TestLongestMatchRequiresCompatibleCompleteTable(t *testing.T) {
	t.Parallel()
	probe := netip.MustParseAddr("::ffff:203.0.113.2")
	table := swtele.ForwardingTable{Family: "ipv4", Coverage: evidence.StatusComplete, Entries: []swtele.ForwardingEntry{{Prefix: netip.MustParsePrefix("0.0.0.0/0"), Installed: swtele.Some(true)}}}
	entries, source := table.LongestMatch(probe)
	if len(entries) != 1 || source != "fib" {
		t.Fatalf("mapped target: %v %s", entries, source)
	}
	if entries, source = table.LongestMatch(netip.MustParseAddr("2001:db8::1")); len(entries) > 0 || source != "" {
		t.Fatal("wrong address family got a verdict")
	}
	table.Coverage = evidence.StatusPartial
	if entries, source = table.LongestMatch(probe); len(entries) > 0 || source != "" {
		t.Fatal("partial table got a verdict")
	}
}

func TestInstallationEvidenceAfterSelectedHostRoute(t *testing.T) {
	t.Parallel()
	ip := netip.MustParseAddr("203.0.113.2")
	table := swtele.ForwardingTable{Family: "ipv4", Coverage: evidence.StatusComplete, Entries: []swtele.ForwardingEntry{
		{Prefix: netip.PrefixFrom(ip, 32), Selected: swtele.Some(true)},
		{Prefix: netip.MustParsePrefix("198.51.100.0/24"), Installed: swtele.Some(false)},
	}}
	if entries, source := table.LongestMatch(ip); source != "fib" || len(entries) != 0 {
		t.Fatalf("selected host route incorrectly installed: %+v, %s", entries, source)
	}
	table.Entries = append(table.Entries, swtele.ForwardingEntry{Prefix: netip.MustParsePrefix("0.0.0.0/0"), Installed: swtele.Some(true)})
	if entries, source := table.LongestMatch(ip); source != "fib" || len(entries) != 1 || entries[0].Prefix.Bits() != 0 {
		t.Fatalf("lost installed default: %+v, %s", entries, source)
	}
}

func TestMatchPrefixCoversWholeTargetBeforeEnumeratingChildren(t *testing.T) {
	t.Parallel()
	entry := func(p string) swtele.ForwardingEntry {
		return swtele.ForwardingEntry{Prefix: netip.MustParsePrefix(p), Selected: swtele.Some(true)}
	}
	table := swtele.ForwardingTable{Family: "ipv4", Coverage: evidence.StatusComplete, Entries: []swtele.ForwardingEntry{
		entry("203.0.113.0/25"), entry("203.0.113.100/32"), entry("0.0.0.0/0"), entry("203.0.112.0/23"), entry("198.51.100.0/24"),
	}}
	q := netip.MustParsePrefix("203.0.113.17/24")
	cover, children, source := table.MatchPrefix(q)
	if source != "rib" || len(cover) != 1 || cover[0].Prefix.String() != "203.0.112.0/23" || len(children) != 2 {
		t.Fatalf("CIDR covered by a more specific route for its network address: %v %v %v", source, cover, children)
	}
	// A later FIB observation invalidates earlier RIB choices in both sets.
	installed := func(p string) swtele.ForwardingEntry {
		e := entry(p)
		e.Selected, e.Installed = swtele.Some(false), swtele.Some(true)
		return e
	}
	table.Entries = append(table.Entries, installed("198.51.100.0/24"), installed("0.0.0.0/0"), installed("203.0.113.128/25"))
	cover, children, source = table.MatchPrefix(q)
	if source != "fib" || len(cover) != 1 || cover[0].Prefix.Bits() != 0 || len(children) != 1 || children[0].Prefix.String() != "203.0.113.128/25" {
		t.Fatalf("incorrect FIB source or prefix eligibility: %s %v %v", source, cover, children)
	}
	table.Coverage = evidence.StatusPartial
	if a, b, s := table.MatchPrefix(q); s != "" || len(a)+len(b) != 0 {
		t.Fatal("incomplete table yielded a prefix decision")
	}
}

func TestCanonicalRoutePrefix(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ input, want string }{
		{"203.0.113.99/24", "203.0.113.0/24"},
		{"2001:db8::42/64", "2001:db8::/64"},
		{"::ffff:203.0.113.99/120", "203.0.113.0/24"},
		{"::ffff:203.0.113.99/96", "0.0.0.0/0"},
		{"::ffff:203.0.113.99/128", "203.0.113.99/32"},
	} {
		if got := swtele.CanonicalRoutePrefix(netip.MustParsePrefix(tt.input)); got.String() != tt.want {
			t.Errorf("normalize %s: %s", tt.input, got)
		}
	}
	for _, p := range []netip.Prefix{{}, netip.MustParsePrefix("::ffff:203.0.113.99/95")} {
		if swtele.CanonicalRoutePrefix(p).IsValid() {
			t.Errorf("accepted ambiguous or invalid prefix %s", p)
		}
	}
}
