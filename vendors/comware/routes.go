package comware

import (
	"net/netip"
	"regexp"
	"strings"

	"github.com/gatework/netops/v2/parse"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors/internal/clidoc"
)

var summaryCount = regexp.MustCompile(`(?i)^Summary count\s*:\s*([0-9]+)$`)

var routeTotals = regexp.MustCompile(`^Destinations\s*:\s*(\d+)\s+Routes\s*:\s*(\d+)$`)

// display ip routing-table reports active IPv4 routes for the public instance.
// Continuation rows contribute additional routes to the preceding destination.
func decodeRoutes(doc *clidoc.Doc, st *state) {
	decodeRouteTable(doc, st, "", doc.Lines)
}

func decodeAllRoutes(doc *clidoc.Doc, st *state) {
	_, blocks := doc.Blocks(func(s string) bool { return strings.HasPrefix(strings.TrimSpace(s), "VPN instance: ") })
	for _, block := range blocks {
		name := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(block[0].Text), "VPN instance: "))
		if name == "public instance" {
			name = ""
		} else if len(strings.Fields(name)) != 1 {
			continue
		}
		doc.Mark(block[0])
		decodeRouteTable(doc, st, name, block[1:])
	}
}

func decodeRouteTable(doc *clidoc.Doc, st *state, name string, lines []parse.Line) {
	t, ok := readRoutes(doc, name, lines, netip.Prefix{})
	if ok {
		st.dev.L3.Forwarding = append(st.dev.L3.Forwarding, t)
	}
}

func decodeDefaultPrefix(doc *clidoc.Doc, st *state) {
	prefix := netip.PrefixFrom(netip.IPv4Unspecified(), 0)
	t, ok := readRoutes(doc, "", doc.Lines, prefix)
	if ok {
		st.dev.L3.Prefixes = append(st.dev.L3.Prefixes, swtele.PrefixObservation{Prefix: prefix, Entries: t.Entries})
	}
}

func readRoutes(doc *clidoc.Doc, name string, lines []parse.Line, exact netip.Prefix) (swtele.ForwardingTable, bool) {
	t := clidoc.RouteTable(name, "ipv4")
	expectedDest, expectedPaths := -1, -1
	destinations := make(map[netip.Prefix]bool)
	rowCount := 0
	header := false
	var current *swtele.ForwardingEntry
	for _, l := range lines {
		line := strings.TrimSpace(l.Text)
		f := strings.Fields(line)
		switch {
		case line == "":
			continue
		case strings.Join(f, " ") == "Destination/Mask Proto Pre Cost NextHop Interface":
			header = true
		case exact.IsValid() && summaryCount.MatchString(line):
			expectedPaths = clidoc.Int(summaryCount.FindStringSubmatch(line)[1]).Or(-1)
			if expectedPaths < 0 {
				continue
			}
		case !exact.IsValid() && routeTotals.MatchString(line):
			m := routeTotals.FindStringSubmatch(line)
			expectedDest, expectedPaths = clidoc.Int(m[1]).Or(-1), clidoc.Int(m[2]).Or(-1)
		case header && len(f) == 6:
			current = nil
			p, ok := clidoc.IPv4Network(f[0])
			hop, valid := routeHop(f[1], f[4], f[5])
			hop.Preference, hop.Metric = clidoc.Uint(f[2]), clidoc.Uint(f[3])
			if !ok || !valid || !hop.Preference.OK || !hop.Metric.OK || exact.IsValid() && p != exact {
				continue
			}
			t.Entries = append(t.Entries, swtele.ForwardingEntry{Prefix: p, Protocol: routeProtocol(f[1]), Selected: swtele.Some(true), NextHops: []swtele.NextHop{hop}})
			current = &t.Entries[len(t.Entries)-1]
			destinations[p] = true
			rowCount++
		case current != nil && len(f) == 2:
			hop, ok := routeHop(current.NextHops[0].Reported.Protocol, f[0], f[1])
			if !ok {
				continue
			}
			hop.Preference, hop.Metric = current.NextHops[0].Preference, current.NextHops[0].Metric
			current.NextHops = append(current.NextHops, hop)
			rowCount++
		default:
			current = nil
			continue
		}
		doc.Mark(l)
	}
	if header || expectedPaths == 0 && (expectedDest == 0 || exact.IsValid()) {
		if (!exact.IsValid() && len(destinations) != expectedDest) || rowCount != expectedPaths {
			doc.Issue(clidoc.IssueMismatch, nil)
		}
		return t, true
	}
	doc.Issue("missing_route_table", nil)
	return t, false
}

func routeProtocol(proto string) swtele.Protocol {
	switch {
	case proto == "Direct":
		return "connected"
	case proto == "BGP4+":
		return swtele.ProtoBGP
	case strings.HasPrefix(proto, "O_"), proto == "OSPF", proto == "OSPFv3":
		return swtele.ProtoOSPF
	}
	return swtele.Protocol(strings.ToLower(proto))
}

func routeHop(proto, next, iface string) (swtele.NextHop, bool) {
	ip, err := netip.ParseAddr(next)
	if err != nil || !ip.Is4() || clidoc.Null(iface) {
		return swtele.NextHop{}, false
	}
	hop, ok := routeAction(proto, ip, longName(iface))
	hop.Reported = swtele.ReportedRouteFields{Protocol: proto, NextHop: next, Interface: iface}
	return hop, ok
}

func routeAction(proto string, ip netip.Addr, name string) (swtele.NextHop, bool) {
	switch {
	case strings.EqualFold(name, "NULL0"):
		return swtele.NextHop{Action: "discard"}, true
	case proto == "Direct" || proto == "connected":
		if strings.HasPrefix(name, "InLoopBack") {
			return swtele.NextHop{Action: "local", Interface: name}, true
		}
		return swtele.NextHop{Action: "connected", Interface: name}, true
	case ip.IsUnspecified():
		return swtele.NextHop{Action: "connected", Interface: name}, true
	case !ip.IsMulticast():
		return swtele.NextHop{Action: "via", Address: ip, Interface: name}, true
	}
	return swtele.NextHop{}, false
}
