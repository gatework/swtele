package ios

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors/internal/clidoc"
)

// IOS omits the prefix length of rows following a single-mask subnet heading.
var (
	subnets     = regexp.MustCompile(`^([0-9./]+) is (variably )?subnetted, [0-9]+ subnets?(?:, [0-9]+ masks?)?$`)
	routeRow    = regexp.MustCompile(`^(([A-Za-z][A-Za-z0-9]*)(?:[ *+%&]+[A-Za-z][A-Za-z0-9]*)?[*+%&]*)\s+([0-9.]+(?:/[0-9]+)?)\s+(.+)$`)
	metricVia   = regexp.MustCompile(`^\[\d+/\d+\] via ([^, ]+)(?:, (.+))?$`)
	routeAge    = regexp.MustCompile(`^(?:\d+:\d+:\d+|(?:\d+[ywdhm])+)$`)
	routeLegend = regexp.MustCompile(`^[A-Za-z0-9*+%&]+ - .+`)
)

var routeProtocols = map[string]swtele.Protocol{
	"L": "local", "C": "connected", "S": "static", "B": "bgp", "O": "ospf", "D": "eigrp",
	"i": "isis", "R": "rip", "H": "nhrp", "l": "lisp",
}

func decodeRoutes(doc *clidoc.Doc, st *state) {
	vrf, named := strings.CutPrefix(doc.Command, "show ip route vrf ")
	if !named {
		vrf = ""
	} else if len(strings.Fields(vrf)) != 1 {
		doc.Issue(clidoc.IssueValue, nil)
		return
	}
	tab := clidoc.RouteTable(vrf, "ipv4")
	mask, current := -1, -1
	header, instance := false, !named
	for _, line := range doc.Lines {
		s := strings.TrimSpace(line.Text)
		switch {
		case s == "", strings.HasPrefix(s, "Codes: "), !header && routeLegend.MatchString(s):
		case named && s == "Routing Table: "+vrf:
			instance = true
		case strings.HasPrefix(s, "Gateway of last resort is "):
			header = true
		case subnets.MatchString(s):
			m := subnets.FindStringSubmatch(s)
			mask, current = -1, -1
			if p, err := netip.ParsePrefix(m[1]); err == nil && m[2] == "" {
				mask = p.Bits()
			}
		case strings.HasPrefix(s, "[") && current >= 0:
			hop, ok := iosHop(s, tab.Entries[current].Protocol)
			if !ok {
				continue
			}
			hop.Reported.Protocol = tab.Entries[current].NextHops[0].Reported.Protocol
			tab.Entries[current].NextHops = append(tab.Entries[current].NextHops, hop)
		default:
			current = -1
			e, ok := iosRoute(s, mask)
			if !ok {
				continue
			}
			tab.Entries = append(tab.Entries, e)
			current = len(tab.Entries) - 1
		}
		doc.Mark(line)
	}
	if !header || !instance {
		doc.Issue(clidoc.IssueValue, nil)
	}
	st.dev.L3.Forwarding = append(st.dev.L3.Forwarding, tab)
}

func iosRoute(s string, mask int) (swtele.ForwardingEntry, bool) {
	m := routeRow.FindStringSubmatch(s)
	if m == nil {
		return swtele.ForwardingEntry{}, false
	}
	p, err := netip.ParsePrefix(m[3])
	if err != nil {
		addr, _ := netip.ParseAddr(m[3])
		p = netip.PrefixFrom(addr, mask)
	}
	if !p.Addr().Is4() || !p.IsValid() || p != p.Masked() {
		return swtele.ForwardingEntry{}, false
	}
	proto := routeProtocols[m[2]]
	hop, ok := iosHop(m[4], proto)
	if !ok || proto == "" {
		return swtele.ForwardingEntry{}, false
	}
	hop.Reported.Protocol = m[1]
	return swtele.ForwardingEntry{Prefix: p, Protocol: proto, Selected: swtele.Some(true), NextHops: []swtele.NextHop{hop}}, true
}

func iosHop(s string, proto swtele.Protocol) (swtele.NextHop, bool) {
	if name, ok := strings.CutPrefix(s, "is directly connected, "); ok && len(strings.Fields(name)) == 1 {
		if strings.EqualFold(name, "Null0") {
			return swtele.NextHop{Action: "discard", Reported: swtele.ReportedRouteFields{Interface: name}}, true
		}
		action := "connected"
		if proto == "local" {
			action = "local"
		}
		return swtele.NextHop{Action: action, Interface: longName(name), Reported: swtele.ReportedRouteFields{Interface: name}}, true
	}
	m := metricVia.FindStringSubmatch(s)
	if m == nil {
		return swtele.NextHop{}, false
	}
	ip, err := netip.ParseAddr(m[1])
	if err != nil || !ip.Is4() || ip.IsUnspecified() || ip.IsMulticast() {
		return swtele.NextHop{}, false
	}
	hop := swtele.NextHop{Action: "recursive", Address: ip, Reported: swtele.ReportedRouteFields{NextHop: m[1]}}
	for f := range strings.SplitSeq(m[2], ", ") {
		if f == "" || routeAge.MatchString(f) {
			continue
		}
		if !shortName.MatchString(f) || strings.ContainsAny(f, " ,()") || hop.Interface != "" {
			return swtele.NextHop{}, false
		}
		hop.Action, hop.Interface, hop.Reported.Interface = "via", longName(f), f
	}
	valid := clidoc.RoutePreferenceMetric(strings.Fields(s)[0], &hop)
	return hop, valid
}

var (
	ipv6Header = regexp.MustCompile(`^IPv6 Routing Table - (.+) - (\d+) entr(?:y|ies)$`)
	ipv6Entry  = regexp.MustCompile(`^(\S+)\s+([0-9a-fA-F:]+/\d+) (\[\d+/\d+\])$`)
)

func decodeIPv6Routes(doc *clidoc.Doc, st *state) {
	requested, named := strings.CutPrefix(doc.Command, "show ipv6 route vrf ")
	tab := clidoc.RouteTable("", "ipv6")
	expected, current := -1, -1
	var metricPair, code string
	for _, l := range doc.Lines {
		s := strings.TrimSpace(l.Text)
		switch {
		case s == "", strings.HasPrefix(s, "Codes: "), routeLegend.MatchString(s):
		case ipv6Header.MatchString(s):
			m := ipv6Header.FindStringSubmatch(s)
			if (named && m[1] != requested) || expected >= 0 {
				doc.Issue(clidoc.IssueValue, &l)
			}
			expected = clidoc.Int(m[2]).Or(-1)
			if m[1] != "default" {
				tab.VRF = m[1]
			}
		case ipv6Entry.MatchString(s):
			m := ipv6Entry.FindStringSubmatch(s)
			p, err := netip.ParsePrefix(m[2])
			proto := routeProtocols[m[1]]
			if strings.HasPrefix(m[1], "O") {
				proto = "ospf"
			}
			if err != nil || !p.Addr().Is6() || p != p.Masked() || proto == "" {
				current = -1
				continue
			}
			tab.Entries = append(tab.Entries, swtele.ForwardingEntry{Prefix: p, Protocol: proto, Selected: swtele.Some(true)})
			current = len(tab.Entries) - 1
			metricPair, code = m[3], m[1]
		case current >= 0 && strings.HasPrefix(s, "via "):
			hop, ok := iosIPv6Hop(s[4:])
			hop.Reported.Protocol = code
			if !ok || !clidoc.RoutePreferenceMetric(metricPair, &hop) {
				continue
			}
			tab.Entries[current].NextHops = append(tab.Entries[current].NextHops, hop)
		default:
			continue
		}
		doc.Mark(l)
	}
	if expected != len(tab.Entries) || slices.ContainsFunc(tab.Entries, func(e swtele.ForwardingEntry) bool { return len(e.NextHops) == 0 }) {
		doc.Issue(clidoc.IssueMismatch, nil)
	}
	st.dev.L3.Forwarding = append(st.dev.L3.Forwarding, tab)
}

func iosIPv6Hop(text string) (swtele.NextHop, bool) {
	next, port, _ := strings.Cut(text, ", ")
	if ip, err := netip.ParseAddr(next); err == nil && ip.Is6() && !ip.IsMulticast() && !ip.IsUnspecified() {
		if port == "" {
			return swtele.NextHop{Action: "recursive", Address: ip, Reported: swtele.ReportedRouteFields{NextHop: next}}, !ip.IsLinkLocalUnicast()
		}
		return swtele.NextHop{Action: "via", Address: ip, Interface: longName(port), Reported: swtele.ReportedRouteFields{NextHop: next, Interface: port}}, shortName.MatchString(port) && !strings.ContainsAny(port, " ,")
	}
	if shortName.MatchString(next) && !strings.ContainsAny(next, " ,") {
		switch port {
		case "receive":
			return swtele.NextHop{Action: "local", Interface: longName(next), Reported: swtele.ReportedRouteFields{Interface: next}}, true
		case "directly connected":
			return swtele.NextHop{Action: "connected", Interface: longName(next), Reported: swtele.ReportedRouteFields{Interface: next}}, true
		}
	}
	return swtele.NextHop{}, false
}
