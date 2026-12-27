package cli

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/gatework/netops/v2/term"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/query"
)

// A fleet row describes one reported forwarding path. The same destination in
// two VRFs, or two next hops of an ECMP route, retain separate rows.
type fleetRoutePath struct {
	vrf, source, action, nextVRF, costTuple string
	columns                                 [6]string
}

func writeFleetRoutes(out *deviceRouteOutput, m query.RouteMatches) {
	var best netip.Prefix
	for _, s := range m.Scopes {
		if s.Prefix.Bits() > best.Bits() {
			best = s.Prefix
		}
	}
	if !best.IsValid() {
		return
	}
	fmt.Fprintf(out, "%s　命中 %s\n", m.Destination, best)
	for _, s := range m.Scopes {
		writeHostGateways(out, s)
	}
	if len(m.Scopes) == 1 && len(m.Scopes[0].Devices) == 1 && len(m.Scopes[0].Attachments) == 0 {
		renderHostScope(out, m.Scopes[0], m.Lookups)
		return
	}
	writeFleetTable(out, m.Scopes, m.Lookups)
}

func writeFleetTable(out *deviceRouteOutput, scopes []query.RouteScopeMatch, lookups []query.DeviceLookup) {
	var paths []fleetRoutePath
	seen := make(map[fleetRoutePath]bool)
	var notes []string
	for _, s := range scopes {
		var group []fleetRoutePath
		for _, d := range s.Devices {
			t := hostRouteTable(d.Device, d.Mgmt, s.VRF, d.Choices, "")
			if len(t.Paths) == 0 || hasPointLookup(lookups, t) {
				continue
			}
			if out.restore != nil && len(t.notes) == 0 {
				out.restore(&t)
			}
			for _, p := range t.Paths {
				path := fleetRoutePath{s.VRF, t.Source, p.NextHop.Action, cmp.Or(p.NextHop.VRF, s.VRF), p.NextHop.CostTuple, p.columns()}
				k := path.key(p)
				if !seen[k] {
					seen[k] = true
					group = append(group, path)
				}
			}
			for _, n := range t.notes {
				n = term.SingleLine(s.VRF) + "  " + n
				if !slices.Contains(notes, n) {
					notes = append(notes, n)
				}
			}
		}
		slices.SortStableFunc(group, func(a, b fleetRoutePath) int {
			return cmp.Or(cmp.Compare(a.order(), b.order()), slices.Compare(a.columns[:], b.columns[:]))
		})
		paths = append(paths, group...)
	}
	table := term.NewTable("VRF", "Destination/Mask", "Proto", "Pre", "Cost", "NextHop", "Interface", "转发动作", "来源")
	for _, p := range paths {
		c := p.columns
		table.Add(p.vrf, c[0], c[1], c[2], c[3], c[4], c[5], routeActionLabel(p.action), routeSource(p.source))
	}
	if table.Len() > 0 {
		_, _ = table.Render(out, 0) // out is an in-memory builder.
	}
	for _, n := range notes {
		fmt.Fprintln(out, n)
	}
}

// Compare normalized fields while displaying the first device's native spelling.
func (p fleetRoutePath) key(route deviceRoutePath) fleetRoutePath {
	p.columns[1] = strings.ToLower(p.columns[1])
	p.columns[5] = swtele.InterfaceKey(cmp.Or(route.NextHop.Interface, route.LogicalPort, route.NextHop.Reported.Interface))
	if route.NextHop.Address.IsValid() {
		p.columns[4] = route.NextHop.Address.Unmap().String()
	}
	return p
}

func (p fleetRoutePath) order() int {
	if p.action == "encap" || p.action == "recursive" || p.action == "lookup" {
		return 1
	}
	return 0
}

func routeActionLabel(action string) string {
	switch action {
	case "connected":
		return "直连"
	case "local":
		return "本机接收"
	case "via":
		return "转发"
	case "encap":
		return "VXLAN 封装"
	case "recursive":
		return "递归"
	case "lookup":
		return "跨 VRF 查表"
	case "discard":
		return "丢弃"
	case "broadcast":
		return "广播"
	default:
		return dash(action)
	}
}

func writeHostGateways(out *deviceRouteOutput, s query.RouteScopeMatch) {
	for _, a := range s.Attachments {
		kind, port := "直连接口", term.SingleLine(a.Interface)
		switch {
		case len(a.Members) > 1 && (a.Adopted || a.Router):
			kind = "共享网关接口"
		case len(a.Members) > 1:
			kind = "共享接口地址"
		case a.Adopted || a.Router && len(s.Attachments) == 1 && len(s.SubnetGateways) == 0:
			kind = "直连网关接口"
		case a.Router && len(s.SubnetGateways) == 0:
			kind = "候选网关接口"
		}
		fmt.Fprintf(out, "%s %s　%s　VRF %s", kind, a.Address, port, term.SingleLine(s.VRF))
		if len(a.Members) == 1 {
			fmt.Fprintf(out, "　%s", term.SingleLine(a.Members[0].Device))
		} else {
			fmt.Fprintf(out, "　%d 台设备共用", len(a.Members))
		}
		fmt.Fprintln(out)
	}
	if len(s.SubnetGateways) > 0 {
		var ips []string
		for _, ip := range s.SubnetGateways {
			ips = append(ips, ip.String())
		}
		fmt.Fprintf(out, "网段内设备采用网关 %s　VRF %s\n", strings.Join(ips, "、"), term.SingleLine(s.VRF))
	}
}
