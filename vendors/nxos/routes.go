package nxos

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/gatework/netops/v2/parse"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors/internal/clidoc"
)

var (
	routeVRF    = regexp.MustCompile(`^(IP Route|IPv6 Routing) Table for VRF "([^"]+)"$`)
	routePrefix = regexp.MustCompile(`^(\S+), ubest/mbest: (\d+)/(\d+)(?:, .*)?$`)
	routeMetric = regexp.MustCompile(`^\[\d+/\d+\]$`)
)

func decodeRoutes(doc *clidoc.Doc, st *state) {
	_, blocks := doc.Blocks(func(s string) bool { return routeVRF.MatchString(strings.TrimSpace(s)) })
	for _, block := range blocks {
		head := routeVRF.FindStringSubmatch(strings.TrimSpace(block[0].Text))
		v6 := strings.HasPrefix(doc.Command, "show ipv6 route")
		if (head[1] == "IPv6 Routing") != v6 {
			continue
		}
		doc.Mark(block[0])
		family := "ipv4"
		if v6 {
			family = "ipv6"
		}
		t := clidoc.RouteTable(head[2], family)
		decodeVRFRoutes(doc, &t, block[1:])
		st.dev.L3.Forwarding = append(st.dev.L3.Forwarding, t)
	}
}

func decodeDefaultPrefix(doc *clidoc.Doc, st *state) {
	prefix := netip.PrefixFrom(netip.IPv4Unspecified(), 0)
	_, blocks := doc.Blocks(func(s string) bool { return routeVRF.MatchString(strings.TrimSpace(s)) })
	if len(blocks) == 0 {
		doc.Issue(clidoc.IssueValue, nil)
	}
	for _, block := range blocks {
		m := routeVRF.FindStringSubmatch(strings.TrimSpace(block[0].Text))
		if m[1] != "IP Route" {
			continue
		}
		doc.Mark(block[0])
		t := clidoc.RouteTable(m[2], "ipv4")
		miss := false
		for _, l := range block[1:] {
			if strings.TrimSpace(l.Text) == "Route not found" {
				doc.Mark(l)
				miss = true
			}
		}
		decodeVRFRoutes(doc, &t, block[1:])
		for _, e := range t.Entries {
			if e.Prefix != prefix {
				doc.Issue(clidoc.IssueValue, &block[0])
				t.Entries = nil
				break
			}
		}
		if (len(t.Entries) == 0) != miss {
			doc.Issue(clidoc.IssueValue, &block[0])
		}
		st.dev.L3.Prefixes = append(st.dev.L3.Prefixes, swtele.PrefixObservation{Prefix: prefix, VRF: t.VRF, Entries: t.Entries})
	}
}

func decodeVRFRoutes(doc *clidoc.Doc, table *swtele.ForwardingTable, lines []parse.Line) {
	var prefix netip.Prefix
	uBest, count, legend := 0, 0, false
	firstEntry := 0
	for _, line := range lines {
		s := strings.TrimSpace(line.Text)
		switch {
		case s == "":
			continue
		case s == "'*' denotes best ucast next-hop":
			legend = true
		case s == "'**' denotes best mcast next-hop", s == "'[x/y]' denotes [preference/metric]", s == "'%<string>' in via output denotes VRF <string>":
		case routePrefix.MatchString(s):
			if count != uBest {
				doc.Issue(clidoc.IssueMismatch, &line)
			}
			m := routePrefix.FindStringSubmatch(s)
			p, err := netip.ParsePrefix(m[1])
			uBest, count = clidoc.Int(m[2]).Or(-1), 0
			prefix = p
			firstEntry = len(table.Entries)
			if err != nil || swtele.RouteFamily(p.Addr()) != table.Family || p != p.Masked() {
				prefix = netip.Prefix{}
				continue
			}
		case prefix.IsValid() && strings.HasPrefix(s, "*via "):
			proto, next, ok := routeVia(strings.TrimPrefix(s, "*via "), table.Family)
			if !ok {
				continue
			}
			addRouteHop(table, firstEntry, prefix, proto, next)
			count++
		case prefix.IsValid() && (strings.HasPrefix(s, "**via ") || strings.HasPrefix(s, "via ")):
			// Multicast best and alternate paths do not participate in unicast LPM.
		default:
			continue
		}
		doc.Mark(line)
	}
	if count != uBest || !prefix.IsValid() && !legend {
		doc.Issue(clidoc.IssueMismatch, nil)
	}
}

func addRouteHop(t *swtele.ForwardingTable, from int, prefix netip.Prefix, proto swtele.Protocol, hop swtele.NextHop) {
	for i := from; i < len(t.Entries); i++ {
		if t.Entries[i].Protocol == proto {
			t.Entries[i].NextHops = append(t.Entries[i].NextHops, hop)
			return
		}
	}
	t.Entries = append(t.Entries, swtele.ForwardingEntry{Prefix: prefix, Protocol: proto, Selected: swtele.Some(true), NextHops: []swtele.NextHop{hop}})
}

func routeVia(text, family string) (swtele.Protocol, swtele.NextHop, bool) {
	fields := strings.Split(text, ",")
	for i := range fields {
		fields[i] = strings.TrimSpace(fields[i])
	}
	metric := slices.IndexFunc(fields, routeMetric.MatchString)
	if metric != 1 && metric != 2 || len(fields) <= metric+2 {
		return "", swtele.NextHop{}, false
	}
	proto := fields[metric+2]
	switch {
	case strings.HasPrefix(proto, "ospf-"):
		proto = "ospf"
	case strings.HasPrefix(proto, "bgp-"):
		proto = "bgp"
	case proto == "direct":
		proto = "connected"
	}
	addr, vrf, _ := strings.Cut(fields[0], "%")
	iface := ""
	if metric == 2 {
		iface = longName(fields[1])
	}
	ip, err := netip.ParseAddr(addr)
	n, ok := nxRouteHop(proto, ip, addr, vrf, iface, text, family)
	n.Reported = swtele.ReportedRouteFields{Protocol: fields[metric+2], NextHop: fields[0]}
	if metric == 2 {
		n.Reported.Interface = fields[1]
	}
	attrs := clidoc.RoutePreferenceMetric(fields[metric], &n)
	return swtele.Protocol(proto), n, attrs && ok && (err == nil || strings.EqualFold(addr, "Null0"))
}

func nxRouteHop(proto string, ip netip.Addr, addr, vrf, iface, row, family string) (swtele.NextHop, bool) {
	if strings.EqualFold(addr, "Null0") || strings.EqualFold(iface, "Null0") {
		return swtele.NextHop{Action: "discard"}, true
	}
	if swtele.RouteFamily(ip) == "" || proto == "" {
		return swtele.NextHop{}, false
	}
	n := swtele.NextHop{Address: ip, Interface: iface, VRF: vrf}
	switch {
	case strings.Contains(row, "encap:"):
		n.Action, n.Interface = "encap", ""
		return n, strings.HasSuffix(row, "encap: VXLAN") && !ip.IsUnspecified() && !ip.IsMulticast() && !ip.IsLinkLocalUnicast()
	case swtele.RouteFamily(ip) != family:
		return swtele.NextHop{}, false
	case proto == "connected" || proto == "local":
		return swtele.NextHop{Action: proto, Interface: iface}, iface != "" && vrf == ""
	case ip.IsUnspecified() || ip.IsMulticast():
		return swtele.NextHop{}, false
	case iface == "":
		if ip.IsLinkLocalUnicast() {
			return swtele.NextHop{}, false
		}
		n.Action = "recursive"
	default:
		n.Action = "via"
	}
	return n, true
}
