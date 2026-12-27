package panos

import (
	"net/netip"
	"regexp"
	"strings"

	"github.com/gatework/netops/v2/parse"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors/internal/clidoc"
)

var virtualRouter = regexp.MustCompile(`^VIRTUAL ROUTER:\s+(.+?)\s+\(id [0-9]+\)$`)

type routerRIB struct {
	name    string
	cols    parse.Columns
	entries []swtele.ForwardingEntry
	closed  bool
}

func (r *routerRIB) finish(doc *clidoc.Doc, d *swtele.Device, count string) {
	n := clidoc.Int(strings.TrimSpace(count))
	if !n.OK || n.V != len(r.entries) || r.cols.Len() == 0 {
		doc.Issue(clidoc.IssueMismatch, nil)
	}
	for _, family := range []string{"ipv4", "ipv6"} {
		table := clidoc.RouteTable(r.name, family)
		table.ObservedSource = "rib"
		for _, entry := range r.entries {
			if swtele.RouteFamily(entry.Prefix.Addr()) == family {
				table.Entries = append(table.Entries, entry)
			}
		}
		if len(table.Entries) > 0 {
			d.L3.Forwarding = append(d.L3.Forwarding, table)
		}
	}
	r.closed = true
}

func (r *routerRIB) truncated(doc *clidoc.Doc) {
	if r.name != "" && !r.closed {
		doc.Issue(clidoc.IssueMismatch, nil)
	}
}

func (r *routerRIB) line(doc *clidoc.Doc, d *swtele.Device, text string) bool {
	s := strings.TrimSpace(text)
	switch {
	case s == "", clidoc.Rule(s), strings.HasPrefix(s, "flags: A:active,"), strings.HasPrefix(s, "Oi:ospf intra-area,"):
		return true
	case strings.HasPrefix(s, "VIRTUAL ROUTER:"):
		header := virtualRouter.FindStringSubmatch(s)
		if header == nil {
			return false
		}
		r.truncated(doc)
		*r = routerRIB{name: header[1]}
	case r.name == "" || r.closed:
		return false
	case strings.HasPrefix(s, "destination"):
		var ok bool
		r.cols, ok = parse.HeaderColumns(text, "destination", "nexthop", "metric", "flags", "age", "interface", "next-AS")
		return ok
	case strings.HasPrefix(s, "total routes shown:"):
		r.finish(doc, d, strings.TrimPrefix(s, "total routes shown:"))
	case r.cols.Len() == 0:
		return false
	default:
		entry, ok := ribEntry(r.cols.Cells(text))
		if !ok {
			return false
		}
		r.entries = append(r.entries, entry)
	}
	return true
}

func decodeRIB(doc *clidoc.Doc, st *state) {
	var router routerRIB
	for _, l := range doc.Lines {
		if router.line(doc, st.dev, l.Text) {
			doc.Mark(l)
		}
	}
	router.truncated(doc)
}

func ribEntry(c []string) (swtele.ForwardingEntry, bool) {
	p, err := netip.ParsePrefix(c[0])
	e := swtele.ForwardingEntry{Prefix: p, Selected: swtele.Some(false)}
	h := swtele.NextHop{Metric: clidoc.Uint(c[2]), Interface: c[5], Reported: swtele.ReportedRouteFields{NextHop: c[1], Protocol: c[3], Interface: c[5]}}
	if err != nil || p != p.Masked() || !h.Metric.OK {
		return e, false
	}
	for flag := range strings.FieldsSeq(c[3]) {
		switch flag {
		case "A":
			e.Selected = swtele.Some(true)
		case "S":
			e.Protocol = swtele.ProtoStatic
		case "B":
			e.Protocol = swtele.ProtoBGP
		case "O", "Oi", "Oo", "O1", "O2":
			e.Protocol = swtele.ProtoOSPF
		case "R":
			e.Protocol = "rip"
		case "H":
			e.Protocol = "local"
			h.Action = "local"
		case "C":
			e.Protocol = "connected"
			h.Action = "connected"
		case "E", "?", "~", "M":
		default:
			return e, false
		}
	}
	if e.Protocol == "" {
		return e, false
	}
	ip, ipErr := netip.ParseAddr(c[1])
	switch {
	case strings.HasPrefix(c[1], "vr ") && len(strings.Fields(c[1])) == 2:
		h.Action, h.VRF = "lookup", strings.Fields(c[1])[1]
	case c[1] == "discard":
		h.Action = "discard"
	case ipErr != nil || ip.BitLen() != p.Addr().BitLen():
		return e, false
	case h.Action == "":
		h.Action, h.Address = "via", ip
	}
	e.NextHops = []swtele.NextHop{h}
	return e, true
}
