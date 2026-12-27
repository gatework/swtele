package cli

import (
	"cmp"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/report"
	"github.com/gatework/swtele/query"
)

var prefixStatusText = map[string]string{
	"exact": "精确命中", "covering": "较短前缀覆盖", "more_specific": "仅有更具体路由",
	"no_match": "无匹配", "unavailable": "证据不足",
}

func (a *app) showRoutePrefix(cmd *cobra.Command, s *session, target netip.Prefix, vrf string, skew time.Duration, focused bool, o *outFlags) error {
	rows := s.q.RoutePrefixes(s.devs, target, vrf, skew)
	if focused {
		if err := writePrefixMatches(a.out(), target, rows, len(s.devs) == 1, s.dataNote(), s.deviceRouteOutput(cmd.Context())); err != nil {
			return err
		}
		confirmed := slices.ContainsFunc(rows, func(r query.RoutePrefixRow) bool { return r.Covering != nil || len(r.MoreSpecific) > 0 })
		a.routeCoverageWarning(cmd, confirmed, o.format)
		return nil
	}
	t := &report.Table{Columns: []string{"设备", "管理地址", "VRF", "查询网段", "匹配", "命中前缀", "来源", "协议及转发", "网段默认网关", "更具体路由", "子前缀覆盖", "表覆盖"}}
	for _, r := range rows {
		var prefix string
		var choices, children, gateways []string
		if r.Covering != nil {
			prefix = r.Covering.Prefix.String()
			for _, c := range r.Covering.Choices {
				choices = append(choices, prefixChoice(r, c))
			}
		}
		for _, e := range r.MoreSpecific {
			children = append(children, e.Prefix.String())
		}
		for _, g := range r.Gateways {
			gateways = append(gateways, gatewayText(g, r.VRF))
		}
		t.Add(r.Device, r.Mgmt.String(), dash(r.VRF), target.String(), cmp.Or(r.Reason, prefixStatusText[r.Status]),
			dash(prefix), strings.ToUpper(dash(r.Source)), dash(strings.Join(choices, "；")), dash(strings.Join(gateways, "；")),
			dash(strings.Join(children, "、")), childCoverageText(r.MoreSpecificCoverage), coverageText[r.Coverage])
	}
	return emitSummaries(a, o, "网段路由查询 "+target.String(), t, rows, s.dataNote())
}

func childCoverageText(s string) string {
	switch s {
	case "full":
		return "全部"
	case "partial":
		return "部分"
	case "none":
		return "无"
	default:
		return "-"
	}
}

func prefixChoice(r query.RoutePrefixRow, c query.RoutePrefixChoice) string {
	return routeChoiceText(query.RouteRow{Prefix: r.Covering.Prefix, Selection: r.Covering.Selection, Protocol: c.Protocol, NextHop: c.NextHop, Publisher: c.Publisher,
		LogicalPort: c.LogicalPort, PhysicalPorts: c.PhysicalPorts, Egress: c.Egress, Resolution: c.Resolution, Status: c.Status, Reason: c.Reason})
}

func gatewayText(g query.SubnetGateway, scope string) string {
	var names []string
	for _, o := range g.Owners {
		names = append(names, fmt.Sprintf("%s %s（VRF %s）", o.Device, o.Interface, o.VRF))
	}
	if len(names) == 0 {
		return fmt.Sprintf("%s（VRF %s，设备归属未确认）", g.Address, scope)
	}
	if len(names) > 1 {
		return fmt.Sprintf("%s（多个接口持有该地址：%s）", g.Address, strings.Join(names, "、"))
	}
	return g.Address.String() + " → " + names[0]
}

// A device selection keeps every observed VRF. Across the fleet, prefer exact
// matches; without one, show the longest whole-network cover.
func writePrefixMatches(w io.Writer, target netip.Prefix, rows []query.RoutePrefixRow, oneDevice bool, note string, b *deviceRouteOutput) error {
	var covering, split []query.RoutePrefixRow
	best, unavailable := -1, 0
	for _, r := range rows {
		switch {
		case r.Covering != nil:
			best = max(best, r.Covering.Prefix.Bits())
			covering = append(covering, r)
		case len(r.MoreSpecific) > 0:
			split = append(split, r)
		case r.Status == "unavailable":
			unavailable++
		}
	}
	if !oneDevice {
		covering = slices.DeleteFunc(covering, func(r query.RoutePrefixRow) bool { return r.Covering.Prefix.Bits() < best })
	}
	switch {
	case len(covering) > 0:
		label := "精确命中"
		if best < target.Bits() {
			label = "最长覆盖 " + netip.PrefixFrom(target.Addr(), best).Masked().String()
		}
		if oneDevice && slices.ContainsFunc(covering, func(r query.RoutePrefixRow) bool { return r.Covering.Prefix.Bits() < best }) {
			label = "各 VRF 命中"
		}
		fmt.Fprintf(b, "%s　%s　%d 张路由表\n", target, label, len(covering))
		renderPrefixTables(b, covering, oneDevice)
	case len(split) > 0:
		fmt.Fprintf(b, "%s　仅有更具体路由\n", target)
	default:
		fmt.Fprintf(b, "%s　无匹配 %d 张表，证据不足 %d 张表\n", target, len(rows)-unavailable, unavailable)
	}
	if len(split) > 0 && (best < target.Bits() || oneDevice) {
		renderPrefixChildren(b, split, oneDevice)
	}
	writeRouteFooter(b, note)
	_, err := io.WriteString(w, b.String())
	return err
}

type prefixRouteScope struct {
	mgmt netip.Addr
	vrf  string
}

// A device may report the same gateway in several VRFs. Count it once.
type gatewayUse map[netip.Addr]map[netip.Addr]bool

func prefixGatewayOwners(rows []query.RoutePrefixRow) map[prefixRouteScope]gatewayUse {
	owners := make(map[prefixRouteScope]gatewayUse)
	for _, row := range rows {
		for _, gw := range row.Gateways {
			if len(gw.Owners) != 1 {
				continue
			}
			owner := gw.Owners[0]
			k := prefixRouteScope{owner.Mgmt, cmp.Or(owner.VRF, "default")}
			if owners[k] == nil {
				owners[k] = make(gatewayUse)
			}
			if owners[k][gw.Address] == nil {
				owners[k][gw.Address] = make(map[netip.Addr]bool)
			}
			owners[k][gw.Address][row.Mgmt] = true
		}
	}
	return owners
}

func prefixPathKind(c query.RoutePrefixChoice) string {
	switch string(c.Protocol) {
	case "direct", "connected", "local", "":
		if c.NextHop.Action == "connected" || c.NextHop.Action == "local" {
			return "直连"
		}
	}
	return cmp.Or(string(c.Protocol), c.NextHop.Action)
}

func renderPrefixTables(b *deviceRouteOutput, rows []query.RoutePrefixRow, oneDevice bool) {
	owners := prefixGatewayOwners(rows)
	// Keep input order within each group, with a verified gateway's own table
	// first even when its local VRF differs from the reporting devices' VRFs.
	gatewayUses := func(r query.RoutePrefixRow) gatewayUse {
		return owners[prefixRouteScope{r.Mgmt, cmp.Or(r.VRF, "default")}]
	}
	priority := func(row query.RoutePrefixRow) int {
		if len(gatewayUses(row)) > 0 {
			return 3
		}
		if len(row.Gateways) > 0 {
			return 2
		}
		if row.Covering.Selection == "" {
			return 1
		}
		return 0
	}
	slices.SortStableFunc(rows, func(a, z query.RoutePrefixRow) int { return cmp.Compare(priority(z), priority(a)) })
	represented := make(map[string]bool)
	hidden, hiddenDirect := 0, 0
	for _, row := range rows {
		addresses := gatewayUses(row)
		newKind, direct := recordPrefixKinds(represented, row.Covering.Choices)
		if !oneDevice && len(addresses) == 0 && !newKind {
			hidden++
			if direct {
				hiddenDirect++
			}
			continue
		}
		table := deviceRouteTable{Device: row.Device, Mgmt: row.Mgmt, ObservedAt: row.ObservedAt, VRF: row.VRF, Source: row.Source,
			Label: prefixGatewayLabel(addresses, row)}
		addPrefixPaths(&table, row.Covering)
		table.write(b)
	}
	if hidden > 0 {
		kind := ""
		if hiddenDirect == hidden {
			kind = "直连"
		}
		fmt.Fprintf(b, "另有 %d 张%s路由表，--detail 查看全部。\n", hidden, kind)
	}
}

func recordPrefixKinds(represented map[string]bool, choices []query.RoutePrefixChoice) (newKind, direct bool) {
	direct = len(choices) > 0
	for _, c := range choices {
		kind := prefixPathKind(c)
		newKind = newKind || !represented[kind]
		direct = direct && kind == "直连"
		represented[kind] = true
	}
	if len(choices) == 0 && !represented[""] {
		newKind, represented[""] = true, true
	}
	return newKind, direct
}

func prefixGatewayLabel(addresses gatewayUse, row query.RoutePrefixRow) string {
	var labels []string
	if len(addresses) > 0 {
		for ip, devices := range addresses {
			labels = append(labels, fmt.Sprintf("%s（%d 台设备采用）", ip, len(devices)))
		}
		slices.Sort(labels)
		return "网关 " + strings.Join(labels, "、")
	}
	for _, g := range row.Gateways {
		labels = append(labels, gatewayText(g, row.VRF))
	}
	if len(labels) > 0 {
		return "采用网关 " + strings.Join(labels, "、")
	}
	return ""
}

func addPrefixPaths(table *deviceRouteTable, e *query.RoutePrefixEntry) {
	table.addSelection(e.Prefix, e.Selection)
	for _, c := range e.Choices {
		table.Paths = append(table.Paths, deviceRoutePath{Prefix: e.Prefix, Protocol: c.Protocol, NextHop: c.NextHop, LogicalPort: c.LogicalPort})
		for _, step := range c.Resolution {
			table.addSelection(step.Prefix, step.Selection)
		}
	}
}

func renderPrefixChildren(b *deviceRouteOutput, rows []query.RoutePrefixRow, oneDevice bool) {
	// Prefer a table that covers the whole requested range with its children.
	slices.SortStableFunc(rows, func(a, z query.RoutePrefixRow) int {
		return cmp.Compare(a.MoreSpecificCoverage, z.MoreSpecificCoverage)
	})
	shown := rows
	if !oneDevice {
		shown = rows[:1]
	}
	for _, row := range shown {
		table := deviceRouteTable{Device: row.Device, Mgmt: row.Mgmt, ObservedAt: row.ObservedAt, VRF: row.VRF, Source: row.Source,
			Label: "子前缀覆盖" + childCoverageText(row.MoreSpecificCoverage) + "网段"}
		for i := range min(len(row.MoreSpecific), routeExamples) {
			addPrefixPaths(&table, &row.MoreSpecific[i])
		}
		table.write(b)
		if len(row.MoreSpecific) > routeExamples {
			fmt.Fprintf(b, "另有 %d 个子前缀，--detail 查看全部。\n", len(row.MoreSpecific)-routeExamples)
		}
	}
	if n := len(rows) - len(shown); n > 0 {
		fmt.Fprintf(b, "另有 %d 张表含子前缀，--detail 查看全部。\n", n)
	}
}
