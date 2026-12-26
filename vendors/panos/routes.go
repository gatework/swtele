package panos

import (
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors/internal/clidoc"
)

var fibInterVR = regexp.MustCompile(`^.+/i\d+$`)

type virtualFIB struct {
	name            string
	ifNames, header bool
	shown, total    swtele.Opt[int]
	entries         []swtele.ForwardingEntry
}

// finish verifies the per-router counters before a truncated display can
// be interpreted as a complete FIB. A family is observed only when identified.
func (f *virtualFIB) finish(doc *clidoc.Doc, dev *swtele.Device) {
	if f.name == "" {
		return
	}
	if !f.header || !f.shown.OK || f.shown.V != len(f.entries) || (f.total.OK && f.total.V != f.shown.V) {
		doc.Issue(clidoc.IssueMismatch, nil)
	}
	for _, family := range []string{"ipv4", "ipv6"} {
		tab := clidoc.RouteTable(f.name, family)
		tab.ObservedSource = "fib"
		for _, e := range f.entries {
			if (family == "ipv4") == e.Prefix.Addr().Is4() {
				tab.Entries = append(tab.Entries, e)
			}
		}
		if len(tab.Entries) > 0 || (len(f.entries) == 0 && family == "ipv4") {
			dev.L3.Forwarding = append(dev.L3.Forwarding, tab)
		}
	}
}

func decodeFIB(doc *clidoc.Doc, st *state) {
	var f virtualFIB
	routers := 0
	for _, line := range doc.Lines {
		s := strings.TrimSpace(line.Text)
		k, v, _ := clidoc.Label(s)
		switch {
		case s == "", clidoc.Rule(s):
		case k == "virtual-router name" && v != "":
			f.finish(doc, st.dev)
			f = virtualFIB{name: v}
			routers++
		case k == "interfaces":
			f.ifNames = true
		case s == "route table:":
			f.ifNames = false
		case f.ifNames && !strings.Contains(s, ":"):
			// The wrapped list precedes the route table and has no routing entries.
		case k == "number of fib entries shown":
			f.shown = clidoc.Int(v)
		case k == "number of fib entries for this fib":
			f.total = clidoc.Int(v)
		case strings.HasPrefix(s, "flags: u - up"), strings.HasPrefix(k, "maximum of "), k == "number of fib entries for device":
		case k == "total virtual-router present", k == "total virtual-router shown":
			// Checked against actual sections below.
		case slices.Equal(strings.Fields(s), []string{"id", "destination", "nexthop", "flags", "interface", "mtu"}):
			f.header = true
		default:
			e, ok := fibEntry(s)
			if !f.header || !ok {
				continue
			}
			f.entries = append(f.entries, e)
		}
		doc.Mark(line)
	}
	f.finish(doc, st.dev)
	doc.CheckCount("total virtual-router shown", routers)
	doc.CheckCount("total virtual-router present", routers)
}

func fibEntry(s string) (swtele.ForwardingEntry, bool) {
	fields := strings.Fields(s)
	if len(fields) != 6 {
		return swtele.ForwardingEntry{}, false
	}
	_, errID := strconv.ParseUint(fields[0], 10, 32)
	_, errMTU := strconv.ParseUint(fields[5], 10, 32)
	p, err := netip.ParsePrefix(fields[1])
	if err != nil || p != p.Masked() || strings.Trim(fields[3], "uhge*") != "" || errID != nil || errMTU != nil {
		return swtele.ForwardingEntry{}, false
	}
	e := swtele.ForwardingEntry{Prefix: p, Installed: swtele.Some(strings.Contains(fields[3], "u"))}
	addr, err := netip.ParseAddr(fields[2])
	hop := swtele.NextHop{Interface: fields[4]}
	switch {
	case err != nil && fibInterVR.MatchString(fields[4]):
		hop = swtele.NextHop{Action: "lookup", VRF: fields[2]}
	case err != nil || addr.BitLen() != p.Addr().BitLen() || addr.IsMulticast():
		return e, false
	case !addr.IsUnspecified():
		hop.Action, hop.Address = "via", addr
	case strings.Contains(fields[3], "h") && p.IsSingleIP():
		hop.Action = "local"
	default:
		hop.Action = "connected"
	}
	hop.Reported = swtele.ReportedRouteFields{NextHop: fields[2], Interface: fields[4]}
	e.NextHops = []swtele.NextHop{hop}
	return e, true
}
