package cli

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/report"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/query"
)

func (a *app) routingPeersCmd() *cobra.Command {
	var protocol, vrf string
	var o outFlags
	cmd := &cobra.Command{
		Use: "peers [选择器...]", Short: "列出 OSPF、BGP 会话和邻居地址所在的已确认链路",
		Example: "  swtele topology peers --batch BATCH --protocol ospf --vrf blue",
		RunE: func(cmd *cobra.Command, args []string) error {
			dims := []evidence.Dimension{swtele.DimOSPF, swtele.DimBGP}
			proto := swtele.Protocol(strings.ToLower(protocol))
			switch string(proto) {
			case "ospf":
				dims = dims[:1]
			case "bgp":
				dims = dims[1:]
			case "":
			default:
				return invalid("无效的路由协议 %q，可选 ospf、bgp", protocol)
			}
			a.refresh[cmd].dims = slices.Concat(dimsTopology, dims)
			s, err := a.portTopologySession(cmd, args, false, 1)
			if err != nil {
				return err
			}
			skew := cmp.Or(s.v.Manifest.ObservationSkew, s.r.Config.ObservationSkew, 30*time.Minute)
			rows := s.q.RoutingPeers(s.devs, proto, vrf, skew)
			t := &report.Table{Columns: []string{"设备", "协议", "VRF", "地址族", "邻居地址", "Router ID", "远端 AS", "状态", "接口", "已确认链路", "覆盖"}}
			for _, r := range rows {
				var links []string
				for _, link := range r.Links {
					links = append(links, fmt.Sprintf("%s ↔ %s %s", link.LocalPort, link.Device, link.Port))
				}
				t.Add(r.Device, strings.ToUpper(string(r.Proto)), cmp.Or(r.VRF, "default"), dash(r.Family), ipTextAddr(r.Address),
					dash(r.RouterID), dash(r.AS), r.State, dash(r.Interface), dash(strings.Join(links, "、")), coverageText[r.Coverage])
			}
			tables := query.PeerTables(s.devs, dims, vrf)
			if a.outputFormat(o.format) == "json" && a.freshness == nil {
				a.freshness = ledgerFreshness(s, s.devs, a.refresh[cmd])
			}
			if a.freshness != nil {
				a.freshness.PeerTables = tables
			}
			incomplete := 0
			for _, table := range tables {
				if !table.Coverage.Complete() {
					incomplete++
				}
			}
			return emitSummaries(a, &o, "路由协议邻居", t, rows,
				fmt.Sprintf("观测到 %d 条匹配的会话，%d 项设备协议表覆盖不完整", len(rows), incomplete), s.dataNote())
		},
	}
	cmd.Flags().StringVar(&protocol, "protocol", "", "按路由协议筛选（ospf 或 bgp）")
	cmd.Flags().StringVar(&vrf, "vrf", "", "按路由域筛选，默认路由域为 default")
	o.add(cmd, 300)
	return a.refreshable(cmd, slices.Concat(dimsTopology, []evidence.Dimension{swtele.DimOSPF, swtele.DimBGP}), nil)
}
