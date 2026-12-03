package hillstone

import (
	"net/netip"
	"regexp"
	"strings"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors/internal/clidoc"
)

var (
	costTuple   = regexp.MustCompile(`\[[0-9]+(?:/[0-9]+)+\]`)
	costLabels  = regexp.MustCompile(`(?i)\[([a-z ]+(?:/[a-z ]+)+)\]`)
	routeVR     = regexp.MustCompile(`^Routing Table for Virtual Router <([^<>]+)>$`)
	routeStart  = regexp.MustCompile(`^([A-Z])([>*b]*)\s+(\S+/\d+)(?:\s+(.+))?$`)
	routeVia    = regexp.MustCompile(`^(?:\[[0-9/]+\] )?via (\S+?), ([^\s,]+)(?: \[[0-9/]+\])?$`)
	routeDirect = regexp.MustCompile(`^(?:\[[0-9/]+\] )?is (directly connected|local address), ([^\s,]+)(?: \[[0-9/]+\])?$`)
)
var routeProtocols = map[byte]swtele.Protocol{
	'K': "kernel", 'C': "connected", 'S': "static", 'R': "rip", 'O': "ospf", 'B': "bgp", 'D': "dhcp",
	'H': "local", 'I': "isis", 'P': "pppoe", 'W': "wireless", 'G': "scvpn", 'V': "vpn", 'M': "import", 'Y': "sync",
	'N': "domain", 'Z': "isp", 'L': "llb", 'A': "autoconf",
}

func decodeRoutes(doc *clidoc.Doc, st *state) {
	family := "ipv4"
	if strings.HasPrefix(doc.Command, "show ipv6 ") {
		family = "ipv6"
	}
	var table *swtele.ForwardingTable
	var path routePath
	var labels []string
	schema := false
	requested, named := strings.CutPrefix(doc.Command, "show ip route vrouter ")
	for _, line := range doc.Lines {
		s := strings.TrimSpace(line.Text)
		switch {
		case s == "", clidoc.Rule(s), strings.HasPrefix(s, "Codes: K - "), strings.HasPrefix(s, "B - BGP,"), strings.HasPrefix(s, "I - ISIS,"), strings.HasPrefix(s, "* - FIB route,"):
			schema = schema || strings.Contains(s, "* - FIB route")
			if m := costLabels.FindStringSubmatch(s); m != nil {
				labels = strings.Split(strings.ToLower(m[1]), "/")
			}
		case routeVR.MatchString(s):
			path.check(doc)
			path = routePath{}
			vrf := routeVR.FindStringSubmatch(s)[1]
			if named && requested != vrf {
				doc.Issue(clidoc.IssueValue, &line)
			}
			tab := clidoc.RouteTable(vrf, family)
			st.dev.L3.Forwarding = append(st.dev.L3.Forwarding, tab)
			table = &st.dev.L3.Forwarding[len(st.dev.L3.Forwarding)-1]
		case table != nil && path.read(doc, table, s, labels):
		default:
			continue
		}
		doc.Mark(line)
	}
	path.check(doc)
	if !schema {
		doc.Issue(clidoc.IssueValue, nil)
	}
}

// In multiline displays the prefix header and each installed path carry separate flags.
type routePath struct {
	entry        swtele.ForwardingEntry
	protocolCode string
	hasHop       bool
}

func (r *routePath) check(doc *clidoc.Doc) {
	if r.entry.Prefix.IsValid() && !r.hasHop {
		doc.Issue(clidoc.IssueValue, nil)
	}
}

func (r *routePath) read(doc *clidoc.Doc, table *swtele.ForwardingTable, s string, labels []string) bool {
	if m := routeStart.FindStringSubmatch(s); m != nil {
		r.check(doc)
		*r = routePath{}
		p, err := netip.ParsePrefix(m[3])
		proto := routeProtocols[m[1][0]]
		if err != nil || swtele.RouteFamily(p.Addr()) != table.Family || p != p.Masked() || proto == "" {
			return false
		}
		r.protocolCode = m[1]
		r.entry = swtele.ForwardingEntry{Prefix: p, Protocol: proto, Installed: swtele.Some(strings.Contains(m[2], "*"))}
		s = m[4]
		if s == "" {
			return true
		}
	} else if rest, ok := strings.CutPrefix(s, "* "); ok && r.entry.Prefix.IsValid() {
		r.entry.Installed = swtele.Some(true)
		s = rest
	} else {
		return false
	}
	e, ok := hillstonePath(r.entry, s, labels)
	if ok {
		if len(e.NextHops) > 0 {
			e.NextHops[0].Reported.Protocol = r.protocolCode
		}
		table.Entries = append(table.Entries, e)
		r.hasHop = true
	}
	return ok
}

func hillstonePath(e swtele.ForwardingEntry, s string, labels []string) (swtele.ForwardingEntry, bool) {
	// A trailing quoted route description does not identify the egress.
	s, _, _ = strings.Cut(s, `, "`)
	var hop swtele.NextHop
	switch {
	case routeDirect.MatchString(s):
		m := routeDirect.FindStringSubmatch(s)
		hop = swtele.NextHop{Interface: m[2], Action: "connected"}
		if m[1] == "local address" {
			hop.Action = "local"
		}
		if strings.EqualFold(m[2], "null0") {
			hop = swtele.NextHop{Action: "discard"}
		}
		hop.Reported.Interface = m[2]
	case routeVia.MatchString(s):
		m := routeVia.FindStringSubmatch(s)
		addr, err := netip.ParseAddr(m[1])
		if err != nil || addr.BitLen() != e.Prefix.Addr().BitLen() || addr.IsUnspecified() || addr.IsMulticast() {
			return e, false
		}
		hop = swtele.NextHop{Action: "via", Address: addr, Interface: m[2], Reported: swtele.ReportedRouteFields{NextHop: m[1], Interface: m[2]}}
	case !e.Installed.Or(false) && strings.HasSuffix(s, " inactive"):
		return e, true
	default:
		return e, false
	}
	tuples := costTuple.FindAllString(s, -1)
	hop.CostTuple = strings.Join(tuples, " ")
	if len(tuples) == 1 {
		values := strings.Split(strings.Trim(tuples[0], "[]"), "/")
		if len(labels) == len(values) {
			for i, label := range labels {
				switch strings.TrimSpace(label) {
				case "distance", "administrative distance", "preference":
					hop.Preference = clidoc.Uint(values[i])
				case "metric", "cost":
					hop.Metric = clidoc.Uint(values[i])
				}
			}
		}
	}
	e.NextHops = []swtele.NextHop{hop}
	return e, true
}
