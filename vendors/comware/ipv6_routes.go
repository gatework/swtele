package comware

import (
	"net/netip"
	"regexp"
	"strings"

	"github.com/gatework/netops/v2/parse"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors/internal/clidoc"
)

var (
	v6Destination = regexp.MustCompile(`^Destination\s*:\s*(\S+)\s+Protocol\s*:\s*(\S+)$`)
	v6NextHop     = regexp.MustCompile(`^NextHop\s*:\s*(\S+)\s+Preference\s*:\s*(\d+)$`)
	v6Interface   = regexp.MustCompile(`^Interface\s*:\s*(\S+)\s+Cost\s*:\s*(\d+)$`)
)

// The IPv6 brief table prints a three-line record for each active route.
// Multiple records may name the same destination with different next hops.
func decodeIPv6Routes(doc *clidoc.Doc, st *state) {
	pre, blocks := doc.Blocks(func(s string) bool {
		return strings.HasPrefix(strings.TrimSpace(s), "Destination:") || v6Destination.MatchString(strings.TrimSpace(s))
	})
	dests, paths := -1, -1
	for _, l := range pre {
		if m := routeTotals.FindStringSubmatch(strings.TrimSpace(l.Text)); m != nil {
			dests, paths = clidoc.Int(m[1]).Or(-1), clidoc.Int(m[2]).Or(-1)
			doc.Mark(l)
		}
	}
	t := clidoc.RouteTable("", "ipv6")
	seen := map[netip.Prefix]bool{}
	for _, block := range blocks {
		e, ok := decodeIPv6Route(doc, block)
		if !ok {
			doc.Issue(clidoc.IssueValue, &block[0])
			continue
		}
		seen[e.Prefix] = true
		t.Entries = append(t.Entries, e)
	}
	if len(seen) != dests || len(t.Entries) != paths {
		doc.Issue(clidoc.IssueMismatch, nil)
	}
	if paths >= 0 {
		st.dev.L3.Forwarding = append(st.dev.L3.Forwarding, t)
	}
}

func decodeIPv6Route(doc *clidoc.Doc, lines []parse.Line) (swtele.ForwardingEntry, bool) {
	var e swtele.ForwardingEntry
	var addr netip.Addr
	var reported swtele.ReportedRouteFields
	var preference, metric swtele.Opt[uint64]
	for _, l := range lines {
		s := strings.TrimSpace(l.Text)
		switch {
		case v6Destination.MatchString(s):
			m := v6Destination.FindStringSubmatch(s)
			p, err := netip.ParsePrefix(m[1])
			if err != nil || swtele.RouteFamily(p.Addr()) != "ipv6" || p != p.Masked() {
				continue
			}
			reported.Protocol = m[2]
			e.Prefix, e.Protocol, e.Selected = p, routeProtocol(m[2]), swtele.Some(true)
		case !addr.IsValid() && v6NextHop.MatchString(s):
			m := v6NextHop.FindStringSubmatch(s)
			ip, err := netip.ParseAddr(m[1])
			preference = clidoc.Uint(m[2])
			if err != nil || swtele.RouteFamily(ip) != "ipv6" {
				continue
			}
			addr, reported.NextHop = ip, m[1]
		case reported.Interface == "" && v6Interface.MatchString(s):
			m := v6Interface.FindStringSubmatch(s)
			reported.Interface, metric = m[1], clidoc.Uint(m[2])
		default:
			continue
		}
		doc.Mark(l)
	}
	if !e.Prefix.IsValid() || !addr.IsValid() || clidoc.Null(reported.Interface) {
		return e, false
	}
	n, ok := routeAction(reported.Protocol, addr, longName(reported.Interface))
	n.Reported = reported
	n.Preference, n.Metric = preference, metric
	e.NextHops = []swtele.NextHop{n}
	return e, ok && preference.OK && metric.OK
}
