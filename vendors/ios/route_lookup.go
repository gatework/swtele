package ios

import (
	"net/netip"
	"regexp"
	"strings"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors/internal/clidoc"
)

func pointRIB(cmd string) (swtele.RouteObservation, bool) { return pointCommand(cmd, "route", "rib") }
func pointCEF(cmd string) (swtele.RouteObservation, bool) { return pointCommand(cmd, "cef", "cef") }

func pointCommand(cmd, noun, source string) (swtele.RouteObservation, bool) {
	var o swtele.RouteObservation
	f := strings.Fields(cmd)
	if len(f) != 4 && len(f) != 6 || f[0] != "show" && f[0] != "sh" || f[1] != "ip" || f[2] != noun {
		return o, false
	}
	if len(f) == 6 {
		if f[3] != "vrf" || strings.ContainsAny(f[4], "|;") {
			return o, false
		}
		if f[4] != "default" {
			o.VRF = f[4]
		}
	}
	ip, err := netip.ParseAddr(f[len(f)-1])
	o.Source, o.Destination = source, ip
	return o, err == nil && ip.Is4()
}

// RecognizesLookup identifies IOS destination lookups by both command scope
// and response syntax when no inventory platform was supplied.
func RecognizesLookup(cmd, raw string) bool {
	if _, ok := pointRIB(cmd); ok {
		return strings.Contains(raw, "Routing entry for ") && strings.Contains(raw, "Routing Descriptor Blocks:")
	}
	if _, ok := pointCEF(cmd); ok {
		for l := range strings.SplitSeq(raw, "\n") {
			f := strings.Fields(l)
			if len(f) > 0 && (f[0] == "nexthop" || f[0] == "attached" || f[0] == "receive") {
				return true
			}
		}
	}
	return false
}

var (
	pointKnown  = regexp.MustCompile(`^Known via "([^"]+)", distance ([0-9]+), metric ([0-9]+)(?:$|[ ,(])`)
	pointMetric = regexp.MustCompile(`^Route metric is ([0-9]+)(?:, traffic share count is [0-9]+)?$`)
)

func decodePointRIB(doc *clidoc.Doc, st *state) {
	decodeRIBEntry(doc, &st.dev.L3.Lookups[len(st.dev.L3.Lookups)-1])
}

func decodeDefaultPrefix(doc *clidoc.Doc, st *state) {
	prefix := netip.PrefixFrom(netip.IPv4Unspecified(), 0)
	obs := swtele.RouteObservation{Destination: prefix.Addr()}
	decodeRIBEntry(doc, &obs)
	p := swtele.PrefixObservation{Prefix: prefix}
	if obs.Entry.Prefix.IsValid() {
		if obs.Entry.Prefix != prefix {
			doc.Issue(clidoc.IssueValue, nil)
			return
		}
		p.Entries = []swtele.ForwardingEntry{obs.Entry}
	}
	st.dev.L3.Prefixes = append(st.dev.L3.Prefixes, p)
}

func decodeRIBEntry(doc *clidoc.Doc, obs *swtele.RouteObservation) {
	e := &obs.Entry
	var pref, metric swtele.Opt[uint64]
	var protocol string
	var blocks, miss bool
	for _, l := range doc.Lines {
		s := strings.TrimSpace(l.Text)
		switch {
		case s == "% Network not in table" || s == "% Subnet not in table":
			miss = true
		case strings.HasPrefix(s, "Routing entry for "):
			p, ok := clidoc.IPv4Network(strings.TrimSuffix(strings.TrimPrefix(s, "Routing entry for "), ", supernet"))
			if !ok || !p.Contains(obs.Destination) || e.Prefix.IsValid() {
				continue
			}
			e.Prefix, e.Selected = p, swtele.Some(true)
		case pointKnown.MatchString(s):
			m := pointKnown.FindStringSubmatch(s)
			fields := strings.Fields(m[1])
			if len(fields) == 0 || e.Protocol != "" {
				continue
			}
			protocol = m[1]
			e.Protocol = swtele.Protocol(strings.ToLower(fields[0]))
			pref, metric = clidoc.Uint(m[2]), clidoc.Uint(m[3])
			if !pref.OK || !metric.OK {
				continue
			}
		case s == "Routing Descriptor Blocks:":
			blocks = true
		case strings.HasPrefix(s, "Last update from "), strings.HasPrefix(s, "Redistributing via "), strings.HasPrefix(s, "Advertised by "):
			// These are entry-level metadata, not the source of every descriptor.
		case blocks:
			if !descriptorLine(e, s, protocol, pref, metric) {
				continue
			}
		default:
			continue
		}
		doc.Mark(l)
	}
	if miss && e.Prefix.IsValid() || !miss && (!blocks || !e.Prefix.IsValid() || !pref.OK || !metric.OK || len(e.NextHops) == 0) {
		doc.Issue(clidoc.IssueValue, nil)
	}
}

func descriptorLine(e *swtele.ForwardingEntry, s, protocol string, preference, metric swtele.Opt[uint64]) bool {
	if m := pointMetric.FindStringSubmatch(s); m != nil && len(e.NextHops) > 0 {
		value := clidoc.Uint(m[1])
		if !value.OK {
			return false
		}
		e.NextHops[len(e.NextHops)-1].Metric = value
		return true
	}
	if addr, found := strings.CutPrefix(s, "Advertising Router: "); found && e.Protocol == swtele.ProtoOSPF && len(e.NextHops) > 0 {
		ip, ok := pointAddress(addr)
		if !ok {
			return false
		}
		e.NextHops[len(e.NextHops)-1].AdvertisingRouter = ip
		return true
	}
	n, ok := pointDescriptor(s, e.Protocol)
	if !ok {
		return false
	}
	n.Preference, n.Metric, n.Reported.Protocol = preference, metric, protocol
	e.NextHops = append(e.NextHops, n)
	return true
}

func pointAddress(s string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(s)
	return ip, err == nil && ip.Is4() && !ip.IsUnspecified() && !ip.IsMulticast()
}

func pointDescriptor(s string, proto swtele.Protocol) (swtele.NextHop, bool) {
	var n swtele.NextHop
	parts := strings.Split(strings.TrimSpace(strings.TrimPrefix(s, "*")), ", ")
	switch parts[0] {
	case "directly connected":
		n.Action = "connected"
		if proto == "local" {
			n.Action = "local"
		}
	default:
		ip, ok := pointAddress(parts[0])
		if !ok {
			return n, false
		}
		n.Action, n.Address, n.Reported.NextHop = "recursive", ip, parts[0]
	}
	for _, part := range parts[1:] {
		switch {
		case strings.HasPrefix(part, "from "):
			ip, ok := pointAddress(strings.TrimPrefix(part, "from "))
			if !ok {
				return n, false
			}
			n.ReportedFrom = ip
		case strings.HasPrefix(part, "via "):
			name := strings.TrimPrefix(part, "via ")
			if !lookupInterface(name) || n.Interface != "" {
				return n, false
			}
			n.Interface, n.Reported.Interface = longName(name), name
			if n.Action == "recursive" {
				n.Action = "via"
			}
			if strings.EqualFold(name, "Null0") {
				n.Action, n.Interface, n.Address = "discard", "", netip.Addr{}
			}
		case routeAge.MatchString(strings.TrimSuffix(part, " ago")):
		default:
			return n, false
		}
	}
	return n, (n.Action != "connected" && n.Action != "local") || n.Interface != ""
}

func lookupInterface(name string) bool {
	return shortName.MatchString(name) && !strings.ContainsAny(name, " ,();|")
}

func decodePointCEF(doc *clidoc.Doc, st *state) {
	obs := &st.dev.L3.Lookups[len(st.dev.L3.Lookups)-1]
	e := &obs.Entry
	var miss bool
	for _, l := range doc.Lines {
		f := strings.Fields(l.Text)
		if len(f) == 0 {
			continue
		}
		if strings.Join(f, " ") == "%Prefix not found" || strings.Join(f, " ") == "% Prefix not found" {
			miss = true
			doc.Mark(l)
			continue
		}
		if strings.Join(f, " ") == "Prefix Next Hop Interface" {
			doc.Mark(l)
			continue
		}
		if p, ok := clidoc.IPv4Network(f[0]); ok {
			if !p.Contains(obs.Destination) || e.Prefix.IsValid() {
				continue
			}
			e.Prefix, e.Installed = p, swtele.Some(true)
			f = f[1:]
			if len(f) == 0 {
				doc.Mark(l)
				continue
			}
		}
		if !e.Prefix.IsValid() {
			continue
		}
		n, ok := cefPath(f)
		if ok {
			e.NextHops = append(e.NextHops, n)
			doc.Mark(l)
		}
	}
	if miss && e.Prefix.IsValid() || !miss && (!e.Prefix.IsValid() || len(e.NextHops) == 0) {
		doc.Issue(clidoc.IssueValue, nil)
	}
}

func cefPath(f []string) (swtele.NextHop, bool) {
	var n swtele.NextHop
	switch f[0] {
	case "attached", "receive":
		n.Reported.NextHop = f[0]
		n.Action = "connected"
		if f[0] == "receive" {
			n.Action = "local"
		}
		if len(f) == 1 {
			return n, n.Action == "local"
		}
		if len(f) == 3 && (f[1] == "to" || f[1] == "for") {
			f = f[1:]
		}
		if len(f) != 2 || !lookupInterface(f[1]) {
			return n, false
		}
		n.Interface, n.Reported.Interface = longName(f[1]), f[1]
	case "drop", "discard", "Null0":
		n.Action, n.Reported.NextHop = "discard", f[0]
		return n, len(f) == 1
	default:
		if f[0] == "nexthop" {
			f = f[1:]
		}
		if len(f) != 2 || !lookupInterface(f[1]) {
			return n, false
		}
		ip, ok := pointAddress(f[0])
		if !ok {
			return n, false
		}
		n.Action, n.Address, n.Interface = "via", ip, longName(f[1])
		n.Reported = swtele.ReportedRouteFields{NextHop: f[0], Interface: f[1]}
	}
	return n, true
}
