package cli

import (
	"cmp"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"

	"github.com/gatework/netops/v2/term"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/query"
)

// Limit examples on the terminal only. The match retains every tied device and branch.
const routeExamples = 3

func writeRouteMatches(w io.Writer, result query.RouteMatches, note string, out *deviceRouteOutput) error {
	if result.FleetSummary && slices.ContainsFunc(result.Scopes, func(s query.RouteScopeMatch) bool { return s.Prefix.IsValid() }) {
		writeFleetRoutes(out, result)
		renderHostEvidence(out, result)
		writeRouteFooter(out, note)
		_, err := io.WriteString(w, out.String())
		return err
	}
	bounds, other := routeBoundaries(result.Scopes)
	for _, g := range bounds {
		fmt.Fprintf(out, "%s 是 %s 的%s。查网段用 swtele route %s。\n", result.Destination, g.prefix, g.kind, g.prefix)
		renderHostScope(out, g.sample, result.Lookups)
	}
	var shown, noMatch, unavailable, omitted int
	for _, scope := range other {
		noMatch += scope.NoMatch
		unavailable += scope.Unavailable
		if scope.Deferred || len(scope.Interfaces) == 0 && !scope.Prefix.IsValid() {
			continue
		}
		if len(bounds) > 0 && scope.Prefix.Bits() == 0 || shown >= routeExamples {
			omitted++
			continue
		}
		renderHostScope(out, scope, result.Lookups)
		shown++
	}
	renderHostEvidence(out, result)
	if len(bounds) == 0 && shown == 0 && len(result.Lookups) == 0 {
		fmt.Fprintf(out, "%s　无匹配 %d 张表，缺少可用路由表 %d 张。\n", result.Destination, noMatch, unavailable)
	}
	if omitted > 0 {
		fmt.Fprintf(out, "另有 %d 个路由域，--detail 查看全部。\n", omitted)
	}
	writeRouteFooter(out, note)
	_, err := io.WriteString(w, out.String())
	return err
}

func renderHostScope(out *deviceRouteOutput, scope query.RouteScopeMatch, lookups []query.DeviceLookup) {
	if len(scope.Devices) > 1 {
		var interfaces []string
		for _, o := range scope.Interfaces {
			label := o.Address.String() + " " + term.SingleLine(o.Interface)
			if !slices.Contains(interfaces, label) {
				interfaces = append(interfaces, label)
			}
		}
		if len(interfaces) > 0 {
			fmt.Fprintf(out, "目标接口 %s　VRF %s\n", strings.Join(interfaces, "、"), term.SingleLine(scope.VRF))
			if scope.Unavailable > 0 {
				fmt.Fprintf(out, "有 %d 张接口所属路由表缺少可用观测。\n", scope.Unavailable)
			}
		}
		writeFleetTable(out, []query.RouteScopeMatch{scope}, lookups)
		return
	}
	for _, d := range scope.Devices {
		var addresses []string
		for _, o := range scope.Interfaces {
			if o.Mgmt == d.Mgmt {
				addresses = append(addresses, o.Address.String()+" "+o.Interface)
			}
		}
		label := ""
		if len(addresses) > 0 {
			label = "目标接口 " + strings.Join(addresses, "、")
		}
		t := hostRouteTable(d.Device, d.Mgmt, scope.VRF, d.Choices, label)
		if len(t.Paths) > 0 {
			if strings.HasSuffix(t.Source, "_lookup") && hasPointLookup(lookups, t) {
				continue
			}
			t.write(out)
		} else if label != "" {
			fmt.Fprintf(out, "%s  VRF %s  %s　未取得命中路由。\n", d.Device, scope.VRF, label)
		}
	}
}

func hostRouteTable(device string, mgmt netip.Addr, vrf string, rows []query.RouteRow, label string) deviceRouteTable {
	t := deviceRouteTable{Device: device, Mgmt: mgmt, VRF: vrf, Label: label}
	for _, r := range rows {
		if !r.Prefix.IsValid() {
			continue
		}
		t.Source = r.Source
		t.ObservedAt = r.ObservedAt
		t.addSelection(r.Prefix, r.Selection)
		for _, step := range r.Resolution {
			t.addSelection(step.Prefix, step.Selection)
		}
		t.Paths = append(t.Paths, deviceRoutePath{r.Prefix, r.Protocol, r.NextHop, r.LogicalPort})
	}
	return t
}

func hasPointLookup(lookups []query.DeviceLookup, t deviceRouteTable) bool {
	return slices.ContainsFunc(lookups, func(l query.DeviceLookup) bool {
		return l.Mgmt == t.Mgmt && cmp.Or(l.Observation.VRF, "default") == cmp.Or(t.VRF, "default") &&
			l.Observation.Source+"_lookup" == t.Source && l.Observation.Coverage.Complete()
	})
}

func boundaryKind(b *query.RouteSubnetBoundary) string {
	if b.Kind == "directed_broadcast" {
		return "定向广播地址"
	}
	return "网络地址"
}

func boundaryText(b *query.RouteSubnetBoundary) string {
	return b.InterfaceAddress.Masked().String() + " 的" + boundaryKind(b)
}

type boundaryGroup struct {
	prefix netip.Prefix
	kind   string
	sample query.RouteScopeMatch
}

// Only collapse a scope when every winning branch has the same observed
// boundary. Preserve host routes, competing actions and exact IP owners.
func routeBoundaries(scopes []query.RouteScopeMatch) ([]boundaryGroup, []query.RouteScopeMatch) {
	var groups []boundaryGroup
	var other []query.RouteScopeMatch
	for _, scope := range scopes {
		var first *query.RouteSubnetBoundary
		common := len(scope.Interfaces) == 0 && scope.Prefix.IsValid()
		for _, d := range scope.Devices {
			for _, row := range d.Choices {
				bound := row.SubnetBoundary
				if bound == nil || first != nil && (first.Kind != bound.Kind || first.InterfaceAddress.Masked() != bound.InterfaceAddress.Masked()) {
					common = false
					continue
				}
				first = bound
			}
		}
		if !common || first == nil {
			other = append(other, scope)
			continue
		}
		p, kind := first.InterfaceAddress.Masked(), boundaryKind(first)
		i := slices.IndexFunc(groups, func(g boundaryGroup) bool { return g.prefix == p && g.kind == kind })
		if i < 0 {
			groups = append(groups, boundaryGroup{prefix: p, kind: kind, sample: scope})
		}
	}
	return groups, other
}

func routeChoiceText(r query.RouteRow) string {
	if !r.Prefix.IsValid() {
		return cmp.Or(r.Reason, "未确认匹配路由")
	}
	var parts []string
	if r.Protocol != "" || r.Source != "" {
		parts = append(parts, strings.TrimSpace(strings.ToUpper(string(r.Protocol)+" "+r.Source)))
	}
	if r.SubnetBoundary != nil {
		return strings.Join(append(parts, boundaryText(r.SubnetBoundary), r.LogicalPort), "　")
	}
	addresses, peers, owners := routeBindings(r.Egress)
	action := routeDecision(r.NextHop)
	port := strings.TrimSpace(r.LogicalPort + " " + routeList(addresses))
	if port != "" && r.NextHop.Action == "via" {
		action = port + " → " + action
		if len(peers) > 0 {
			states := make([]string, 0, len(peers))
			for _, p := range r.Egress.Peers {
				states = append(states, strings.TrimSpace(strings.ToUpper(string(p.Proto))+" 邻居 "+p.State))
			}
			action += "（" + routeList(states) + "）"
			peers = nil
		}
	} else if port != "" {
		action += "　" + port
	}
	parts = append(parts, action)
	if r.Publisher != nil && len(r.Publisher.Owners) > 0 {
		parts = append(parts, "通告设备 "+publisherText(r.Publisher))
	}
	if attrs := routeRowAttributes(r); attrs != "" {
		parts = append(parts, attrs)
	}
	if e := r.Egress; e != nil && e.NextHop.IsValid() && len(r.Resolution) > 0 {
		parts = append(parts, "解析至 "+e.NextHop.String()+" (VRF "+e.VRF+")")
	}
	if len(peers) > 0 {
		parts = append(parts, "路由邻居 "+routeList(peers))
	}
	if len(owners) > 0 {
		parts = append(parts, "下一跳地址归属 "+routeList(owners))
	}
	var ports []string
	for _, p := range r.PhysicalPorts {
		if p.Neighbor == "" && swtele.InterfaceKey(p.Name) == swtele.InterfaceKey(r.LogicalPort) {
			continue
		}
		name := p.Name
		if p.Neighbor != "" {
			name += " → " + strings.TrimSpace(p.Neighbor+" "+p.NeighborPort)
		}
		ports = append(ports, name)
	}
	if len(ports) > 0 {
		parts = append(parts, "物理口 "+routeList(ports))
	}
	if r.Status == "unresolved" {
		parts = append(parts, "出口未确认（"+r.Reason+"）")
	}
	return strings.Join(parts, "　")
}

func routeBindings(e *query.RouteEgress) (addresses, peers, owners []string) {
	if e == nil {
		return
	}
	for _, a := range e.Addresses {
		addresses = append(addresses, a.String())
	}
	for _, p := range e.Peers {
		peers = append(peers, strings.TrimSpace(strings.ToUpper(string(p.Proto))+" "+p.Address.String()+" "+p.State))
	}
	for _, o := range e.Owners {
		label := o.Device + " " + o.Interface
		if o.VRF != e.VRF {
			label += " (VRF " + o.VRF + ")"
		}
		owners = append(owners, label)
	}
	return
}

func routeList(values []string) string {
	if len(values) <= routeExamples {
		return strings.Join(values, "、")
	}
	return fmt.Sprintf("%s 等 %d 项", strings.Join(values[:routeExamples], "、"), len(values))
}
