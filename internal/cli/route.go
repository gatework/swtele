package cli

import (
	"cmp"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/report"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/query"
)

func (a *app) routeCmd() *cobra.Command {
	var vrf string
	var detail bool
	var o outFlags
	cmd := &cobra.Command{
		Use: "route <目的 IP 或 CIDR>", Short: "查询 IP 的转发出口或网段路由及网关", Args: cobra.ExactArgs(1),
		Long:    "输入 IP 查最长匹配路由、下一跳和网关接口，相同转发路径只显示一次。输入 CIDR 查整个网段。用 --select 查指定设备的路由，--vrf 限定路由域，--detail 查看逐设备明细。Pre 是管理距离或优先级，Cost 是协议开销。",
		Example: "  swtele route 203.0.113.8\n  swtele route 203.0.113.0/24\n  swtele route 203.0.113.8 --vrf blue --select role=core --json",
		RunE: func(cmd *cobra.Command, args []string) error {
			ip, prefix, err := routeTarget(args[0])
			if err != nil {
				return err
			}
			vrf = strings.TrimSpace(vrf)
			if cmd.Flags().Changed("vrf") && vrf == "" {
				return invalid("--vrf 需要路由实例名称，默认实例用 default")
			}
			sp := a.refresh[cmd]
			sp.routeFamily, sp.routeVRF, sp.routeTarget = swtele.RouteFamily(ip), vrf, prefix
			if !prefix.IsValid() {
				sp.routeTarget = netip.PrefixFrom(ip, ip.BitLen())
			}
			s, err := a.portTopologySession(cmd, nil, false, 1)
			if err != nil {
				return err
			}
			skew := cmp.Or(s.v.Manifest.ObservationSkew, s.r.Config.ObservationSkew, 30*time.Minute)
			flags := cmd.Flags()
			focused := a.human(&o) && !detail && !flags.Changed("sort") && !flags.Changed("desc-order") && !flags.Changed("limit")
			if prefix.IsValid() {
				return a.showRoutePrefix(cmd, s, prefix, vrf, skew, focused, &o)
			}
			if focused {
				lookup := s.q.MatchEndpoint
				if s.selected && len(s.devs) == 1 {
					lookup = s.q.MatchRoutes
				}
				result := lookup(s.devs, ip, vrf, skew)
				if err := writeRouteMatches(a.out(), result, s.dataNote(), s.deviceRouteOutput(cmd.Context())); err != nil {
					return err
				}
				matched := slices.ContainsFunc(result.Rows, func(r query.RouteRow) bool { return r.Prefix.IsValid() })
				observed := slices.ContainsFunc(result.Lookups, func(d query.DeviceLookup) bool { return d.Observation.Coverage.Complete() })
				a.routeCoverageWarning(cmd, matched || observed, o.format)
				return nil
			}
			rows := s.q.Routes(s.devs, ip.Unmap(), vrf, skew)
			t := &report.Table{Columns: []string{"设备", "管理地址", "VRF", "命中前缀", "协议", "来源", "转发动作", "出接口", "物理口及邻居", "表覆盖", "结果", "出接口地址", "路由邻居", "下一跳地址归属", "选路属性", "设备单地址点查"}}
			for _, r := range rows {
				addRoute(t, r)
			}
			return emitSummaries(a, &o, "路由查询 "+ip.String(), t, rows, s.dataNote())
		},
	}
	cmd.Flags().StringVar(&vrf, "vrf", "", "路由实例，省略时查询各实例")
	cmd.Flags().BoolVar(&detail, "detail", false, "列出所有所选设备和路由实例的逐条命中、出口及覆盖情况")
	o.add(cmd, 0)
	return cmd
}

func routeTarget(input string) (netip.Addr, netip.Prefix, error) {
	if ip, err := netip.ParseAddr(input); err == nil && ip.Zone() == "" {
		return ip.Unmap(), netip.Prefix{}, nil
	}
	if p, err := netip.ParsePrefix(input); err == nil {
		if prefix := swtele.CanonicalRoutePrefix(p); prefix.IsValid() {
			return prefix.Addr(), prefix, nil
		}
	}
	return netip.Addr{}, netip.Prefix{}, invalid("请输入有效的 IPv4、IPv6 地址或 CIDR 网段（如 203.0.113.0/24）")
}

func addRoute(t *report.Table, r query.RouteRow) {
	prefix := "-"
	if r.Prefix.IsValid() {
		prefix = r.Prefix.String()
	}
	ports := make([]string, 0, len(r.PhysicalPorts))
	for _, p := range r.PhysicalPorts {
		name := p.Name
		if p.Neighbor != "" {
			name += " → " + strings.TrimSpace(p.Neighbor+" "+p.NeighborPort)
		}
		ports = append(ports, name)
	}
	status := r.Reason
	if status == "" && r.Status == "matched" {
		status = "命中"
	}
	if r.SubnetBoundary != nil {
		status = boundaryText(r.SubnetBoundary)
	}
	addresses, peers, owners := routeBindings(r.Egress)
	var lookups []string
	for _, obs := range r.PointLookups {
		lookups = append(lookups, pointLookupText(obs))
	}
	t.Add(r.Device, r.Mgmt.String(), dash(r.VRF), prefix, dash(string(r.Protocol)), strings.ToUpper(dash(r.Source)),
		routeDecision(r.NextHop), dash(r.LogicalPort), dash(strings.Join(ports, "、")), coverageText[r.Coverage], cmp.Or(status, r.Status),
		dash(strings.Join(addresses, "、")), dash(strings.Join(peers, "、")), dash(strings.Join(owners, "、")), dash(routeRowAttributes(r)), dash(strings.Join(lookups, "；")))
}

func routeDecision(n swtele.NextHop) string {
	switch n.Action {
	case "via", "recursive", "encap":
		label := "下一跳"
		switch n.Action {
		case "recursive":
			label = "递归查询"
		case "encap":
			label = "VXLAN 封装"
		}
		addr := ipTextAddr(n.Address)
		if n.VRF != "" {
			addr += " (" + n.VRF + ")"
		}
		return label + " " + addr
	case "lookup":
		return "继续查 VRF " + n.VRF
	case "local":
		return "本机接收"
	case "connected":
		return "直连"
	case "discard":
		return "丢弃"
	case "broadcast":
		return "广播"
	default:
		return dash(n.Action)
	}
}

func runtimeCollectionNote(mode cache.Mode) string {
	if mode == cache.ModeLive {
		return "将实时采集"
	}
	return "缓存缺失或过期时联机采集"
}

// routeAcquisitionHint explains first-run prerequisites when there are no usable observations.
func routeAcquisitionHint(mode cache.Mode, receipts []cache.Freshness) error {
	if mode == cache.ModeOffline {
		return errors.New("离线缓存缺少本次路由查询所需的数据，请先在线采集或用 --batch 选择已有批次")
	}
	if len(receipts) > 0 && !slices.ContainsFunc(receipts, func(f cache.Freshness) bool { return f.Failure != failure.CodeNoCreds }) {
		return errors.New("缺少设备凭据，请检查 .env 中的 NC_DEVICE_USERNAME、NC_DEVICE_PASSWORD 或平台专用凭据")
	}
	return nil
}
