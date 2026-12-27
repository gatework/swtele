package alteon

import (
	"encoding/binary"
	"math/bits"
	"net/netip"
	"strings"

	"github.com/gatework/netops/v2/parse"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors/internal/clidoc"
)

func decodeRoutes(doc *clidoc.Doc, st *state) {
	tab := clidoc.RouteTable("", "ipv4")
	var cols parse.Columns
	var legend, header bool
	for _, l := range doc.Lines {
		s := strings.TrimSpace(l.Text)
		switch {
		case s == "":
		case s == "Status code: * - best":
			legend = true
		case strings.Join(strings.Fields(s), " ") == "Destination Mask Gateway/TunnelID Type Tag Metr If",
			strings.Join(strings.Fields(s), " ") == "Destination Mask Gateway Type Tag Metr If":
			header = true
		case header && clidoc.Rule(s):
			var ok bool
			cols, ok = parse.RulerColumns(l.Text, '-')
			if !ok || cols.Len() != 7 {
				continue
			}
		case cols.Len() == 7:
			row, ok := alteonRoute(cols.Cells(l.Text), strings.HasPrefix(s, "*"))
			if !ok {
				continue
			}
			tab.Entries = append(tab.Entries, row)
		default:
			continue
		}
		doc.Mark(l)
	}
	if cols.Len() == 7 {
		if !legend {
			doc.Issue(clidoc.IssueValue, nil)
		}
		st.dev.L3.Forwarding = append(st.dev.L3.Forwarding, tab)
	}
}

func alteonRoute(f []string, best bool) (swtele.ForwardingEntry, bool) {
	p, ok := ipv4Prefix(f[0], f[1])
	if !ok || p != p.Masked() {
		return swtele.ForwardingEntry{}, false
	}
	ip, err := netip.ParseAddr(f[2])
	if err != nil || !ip.Is4() {
		return swtele.ForwardingEntry{}, false
	}
	name := ""
	if f[6] != "" {
		if !clidoc.Uint(f[6]).OK {
			return swtele.ForwardingEntry{}, false
		}
		name = "IF" + f[6]
	}
	n, ok := alteonHop(f[3], f[4], ip, name)
	if !ok {
		return swtele.ForwardingEntry{}, false
	}
	n.Reported = swtele.ReportedRouteFields{Protocol: f[4], NextHop: f[2], Interface: f[6]}
	if f[5] != "" && !clidoc.Null(f[5]) {
		n.Metric = clidoc.Uint(f[5])
		if !n.Metric.OK {
			return swtele.ForwardingEntry{}, false
		}
	}
	return swtele.ForwardingEntry{Prefix: p, Protocol: swtele.Protocol(f[4]), Selected: swtele.Some(best), NextHops: []swtele.NextHop{n}}, true
}

func alteonHop(kind, tag string, ip netip.Addr, iface string) (swtele.NextHop, bool) {
	switch kind {
	case "indirect":
		if ip.IsUnspecified() || ip.IsMulticast() {
			break
		}
		if iface == "" {
			return swtele.NextHop{Action: "recursive", Address: ip}, true
		}
		return swtele.NextHop{Action: "via", Address: ip, Interface: iface}, true
	case "direct":
		if tag == "vip" {
			return swtele.NextHop{Action: "local", Interface: iface}, true
		}
		return swtele.NextHop{Action: "connected", Interface: iface}, iface != ""
	case "local", "broadcast":
		return swtele.NextHop{Action: kind, Interface: iface}, true
	case "martian":
		return swtele.NextHop{Action: "discard"}, true
	}
	return swtele.NextHop{}, false
}

// ipv4Prefix keeps host bits for interface addresses and checks that the
// dotted mask is contiguous, including the valid zero-length default mask.
func ipv4Prefix(address, netmask string) (netip.Prefix, bool) {
	addr, e1 := netip.ParseAddr(address)
	mask, e2 := netip.ParseAddr(netmask)
	if e1 != nil || e2 != nil || !addr.Is4() || !mask.Is4() {
		return netip.Prefix{}, false
	}
	word := binary.BigEndian.Uint32(mask.AsSlice())
	prefixLen := bits.LeadingZeros32(^word)
	return netip.PrefixFrom(addr, prefixLen), word == ^uint32(0)<<(32-prefixLen)
}
