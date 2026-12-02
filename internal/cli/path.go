package cli

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/assess"
	"github.com/gatework/netops/report"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/path"
	"github.com/gatework/swtele/query"
)

var pathStatusText = map[path.Status]string{path.Found: "已找到", path.Partial: "不完整", path.Unlocated: "端点未定位"}

func (a *app) pathCmd() *cobra.Command {
	var o outFlags
	var detail bool
	var src, dst locationFilter
	cmd := &cobra.Command{
		Use: "path <源 IP|MAC> <目的 IP|MAC>", Aliases: []string{"路径"}, Short: shortPath, Args: cobra.ExactArgs(2),
		Example: "  swtele path 192.0.2.10 192.0.2.20\n  swtele path 192.0.2.10 198.51.100.7 --format json",
		RunE: func(cmd *cobra.Command, args []string) error {
			s, err := a.querySession(cmd, nil, detail, args)
			if err != nil {
				return err
			}
			v, err := a.bindAccessView(cmd.Context(), s, locationFilter{}, time.Time{}, args...)
			if err != nil {
				return err
			}
			from, err := v.resolvePathEnd(cmd.Context(), args[0], src)
			if err != nil {
				return err
			}
			to, err := v.resolvePathEnd(cmd.Context(), args[1], dst)
			if err != nil {
				return err
			}
			r := s.v.TraceLocations(from.traceLocation(), to.traceLocation(), locate.Options{TrunkLimit: s.r.Config.TrunkLimit, MaxSkew: s.v.Manifest.ObservationSkew})
			return a.printTrace(cmd, &o, s, r, from, to, detail)
		},
	}
	cmd.Flags().StringVar(&src.scope, "src-scope", "", "源地址所属网络范围 ID")
	cmd.Flags().StringVar(&dst.scope, "dst-scope", "", "目的地址所属网络范围 ID")
	cmd.Flags().StringVar(&src.vrf, "src-vrf", "", "源地址所属 VRF")
	cmd.Flags().StringVar(&dst.vrf, "dst-vrf", "", "目的地址所属 VRF")
	cmd.Flags().BoolVar(&detail, "detail", false, "显示链路速率、错包增长、收光与风险")
	o.add(cmd, 0)
	cmd.AddCommand(a.refreshable(a.accessCmd(), dimsLocate, endpointDevices))
	return cmd
}

// Both endpoints use one immutable ledger and catalog snapshot, with their own scopes.
func (v *accessView) resolvePathEnd(ctx context.Context, target string, f locationFilter) (located, error) {
	if f.scope != "" {
		found := false
		for _, s := range v.manual.Scopes {
			if s.ID != f.scope {
				continue
			}
			if f.vrf != "" && f.vrf != s.VRF {
				return located{}, invalid("范围 %s 与所选 VRF %s 不一致", s.ID, f.vrf)
			}
			found = true
			break
		}
		if !found {
			return located{}, invalid("找不到网络范围 %q，请用 swtele network scope list 查看", f.scope)
		}
	}
	scoped := *v
	scoped.options = f
	end, err := scoped.resolve(ctx, target)
	end.RoutingVRF = f.vrf
	if len(end.Networks) == 1 {
		end.NetworkScope = end.Networks[0].ID
		if end.RoutingVRF == "" {
			end.RoutingVRF = end.Networks[0].VRF
		}
	}
	return end, err
}

type pathRow struct {
	path.Hop
	section  string
	position int
}

func traceRows(r path.Result) (rows []pathRow, gaps []string) {
	add := func(label string, hops []path.Hop) {
		for i, h := range hops {
			rows = append(rows, pathRow{h, label, i + 1})
		}
	}
	add("端到端", r.Hops)
	branches := func(side string, alternatives []path.Branch) {
		for i, b := range alternatives {
			label := fmt.Sprintf("%s %d", side, i+1)
			add(label, b.Hops)
			if b.Reason != "" {
				gaps = append(gaps, label+"："+b.Reason)
			}
		}
	}
	branches("源端", r.FromBranches)
	branches("目的端", r.ToBranches)
	return rows, gaps
}

func (a *app) printTrace(cmd *cobra.Command, o *outFlags, s *session, r path.Result, from, to located, detail bool) error {
	rows, gaps := traceRows(r)
	t, err := a.traceTable(cmd, s, r, rows, detail)
	if err != nil {
		return err
	}

	status := pathStatusText[r.Status]
	if len(r.Hops) > 0 {
		for _, h := range r.Hops {
			if r.Status == path.Found && h.Unchecked {
				status = "找到拓扑路径，转发状态待核实"
				break
			}
		}
		if r.Status == path.Found && r.GatewayUnchecked {
			status = "找到接入拓扑，共用网关的运行转发表待核实"
		}
		status += fmt.Sprintf("，%d 跳", len(r.Hops))
	}
	notes := []string{fmt.Sprintf("%s → %s：%s", from.Query, to.Query, status), "源端：" + endText(from), "目的端：" + endText(to)}
	if r.Reason != "" {
		notes = append(notes, "原因："+r.Reason)
	}
	notes = append(notes, gaps...)
	for _, h := range rows {
		if h.Unchecked {
			notes = append(notes, "部分链路的 VLAN 承载、端口或 STP 转发状态待核实")
			break
		}
	}
	if a.human(o) {
		for _, line := range notes {
			fmt.Fprintln(a.out(), line)
		}
		notes = nil
		if len(t.Rows) == 0 {
			fmt.Fprintln(a.out(), s.dataNote())
			return nil
		}
	}
	notes = append(notes, s.dataNote())
	data := struct {
		path.Result
		From located `json:"from"`
		To   located `json:"to"`
	}{r, from, to}
	return a.emit(o, "转发路径", t, data, notes...)
}

func (a *app) traceTable(cmd *cobra.Command, s *session, r path.Result, rows []pathRow, detail bool) (*report.Table, error) {
	t := &report.Table{Columns: []string{"路径段", "跳", "设备", "入端口", "出端口", "VLAN", "链路或路由依据"}}
	var risks [][]string
	if detail {
		t.Columns = append(t.Columns, "速率", "错包增长", "收光", "风险")
		var err error
		risks, err = a.pathRisks(cmd, s, rows)
		if err != nil {
			return nil, err
		}
	}
	addRoutes := true
	for n, h := range rows {
		if addRoutes && strings.HasPrefix(h.section, "目的端") {
			addRouteRows(t, r.Routes, detail)
			addRoutes = false
		}
		name := h.Name
		if h.Routed {
			name += "（网关）"
		}
		vlan := "-"
		if h.VLAN > 0 {
			vlan = fmt.Sprint(h.VLAN)
		}
		if h.InVLAN > 0 {
			vlan = fmt.Sprintf("%d → %d", h.InVLAN, h.VLAN)
		}
		link := "-"
		if h.Unchecked {
			link = "双向邻接，转发待核实"
		} else if h.position > 1 {
			link = "双向邻接，承载已核实"
		}
		row := []string{h.section, fmt.Sprint(h.position), name, portState(h.Device, h.In), portState(h.Device, h.Out), vlan, link}
		if detail {
			row = append(row, hopSpeed(h.Hop), hopGrowth(s, h.Hop), hopOptics(h.Hop), dash(strings.Join(risks[n], "；")))
		}
		t.Add(row...)
	}
	if addRoutes {
		addRouteRows(t, r.Routes, detail)
	}
	return t, nil
}

func addRouteRows(t *report.Table, routes []path.RouteBranch, detail bool) {
	add := func(row ...string) {
		if detail {
			row = append(row, "-", "-", "-", "-")
		}
		t.Add(row...)
	}
	for i, branch := range routes {
		label := fmt.Sprintf("三层 %d", i+1)
		for j, step := range branch.Steps {
			var action string
			switch step.Action {
			case "via":
				action = "下一跳 " + step.Address.String()
			case "recursive":
				action = "递归查询 " + step.Address.String()
			case "lookup":
				action = "继续查 VRF " + step.NextHop.VRF
			case "local":
				action = "本地接收"
			case "connected":
				action = "直连"
			case "discard":
				action = "丢弃"
			}
			rule := fmt.Sprintf("%s 查 %s，匹配 %s，%s", step.VRF, step.Lookup, step.Prefix, action)
			if detail {
				rule += fmt.Sprintf("（%s %s %s）", strings.ToUpper(step.Source), step.Protocol, step.ObservedAt.Format(time.RFC3339))
			}
			add(label, fmt.Sprint(j+1), step.Device, "-", dash(step.Interface), "-", rule)
		}
		stop := branch.Stop
		add(label, "结果", stop.Device, "-", "-", "-", fmt.Sprintf("%s 查 %s，%s", stop.VRF, stop.Lookup, stop.Reason))
	}
}

func endText(l located) string {
	parts := []string{l.conclusion()}
	for _, p := range l.Access {
		parts = append(parts, p.Device+" "+p.Interface)
		for _, peer := range p.Peers {
			parts = append(parts, accessPeerText(peer))
		}
	}
	return strings.Join(parts, "，")
}

// Trace only from access ports proven in the wired topology. An AP's wired
// uplink alone does not establish how the controller forwards client traffic.
func (l *located) traceLocation() locate.Location {
	end := l.Location
	if l.ScopeAmbiguous {
		end.Confidence = locate.Ambiguous
		return end
	}
	if len(end.Access) == 0 && len(l.Downstream) > 0 && (l.Level == string(locate.Exact) || l.Level == string(locate.Shared)) {
		end.Access, end.Confidence = l.Downstream[0].Access, l.Downstream[0].Confidence
	}
	return end
}

// portState renders a hop port with its aggregate and state.
func portState(d *swtele.Device, port string) string {
	if port == "" {
		return "-"
	}
	i := d.Interfaces.Get(port)
	if i == nil {
		return port
	}
	out := port
	if i.Aggregate != "" {
		out += "（" + i.Aggregate + "）"
	}
	if cfg := d.Config.Port(i.Name); !i.Up() || i.Disabled(cfg) {
		out += " " + stateText(i, cfg)
	}
	return out
}

func hopPorts(h path.Hop) []*swtele.Interface {
	var out []*swtele.Interface
	for _, p := range []string{h.In, h.Out} {
		if i := h.Device.Interfaces.Get(p); p != "" && i != nil && (i.Kind == swtele.KindPhysical || i.Kind == swtele.KindAggregate) {
			out = append(out, i)
		}
	}
	return out
}

func hopSpeed(h path.Hop) string {
	var parts []string
	for _, i := range hopPorts(h) {
		parts = append(parts, speed(i.Speed))
	}
	return dash(strings.Join(parts, "/"))
}

func hopGrowth(s *session, h path.Hop) string {
	var parts []string
	for _, r := range s.q.Ports([]*swtele.Device{h.Device}) {
		for _, i := range hopPorts(h) {
			if r.Port != i {
				continue
			}
			if g, ok := query.Growth(r); ok && g > 0 {
				parts = append(parts, fmt.Sprintf("%s +%d", i.Name, g))
			}
		}
	}
	return dash(strings.Join(parts, "，"))
}

func hopOptics(h path.Hop) string {
	var parts []string
	for _, i := range hopPorts(h) {
		if i.Optics == nil || !i.Optics.Present {
			continue
		}
		if l := defaultOpticThresholds.opticLevel(query.OpticRow{Device: h.Device, Port: i, Optic: i.Optics}); l != "正常" {
			parts = append(parts, i.Name+" "+l)
		}
	}
	return dash(strings.Join(parts, "，"))
}

// pathRisks returns, per hop, the findings about the device as a whole or
// about the hop's ports.
func (a *app) pathRisks(cmd *cobra.Command, s *session, hops []pathRow) ([][]string, error) {
	out := make([][]string, len(hops))
	if len(hops) == 0 {
		return out, nil
	}
	var devs []*swtele.Device
	seen := map[*swtele.Device]bool{}
	for _, h := range hops {
		if !seen[h.Device] {
			seen[h.Device] = true
			devs = append(devs, h.Device)
		}
	}
	res, err := (&session{v: s.v, r: s.r, devs: devs}).assess(cmd.Context())
	if err != nil {
		return nil, err
	}
	for n, h := range hops {
		keys := map[string]bool{}
		for _, i := range hopPorts(h.Hop) {
			keys[i.Key()] = true
		}
		for _, da := range res {
			if da.Device != h.Device {
				continue
			}
			for _, f := range da.Assessment.Findings {
				// Findings on the hop's ports; of the device-wide ones only
				// the high ones bear on forwarding.
				parts := f.Subject.Parts()
				onPort := len(parts) > 1 && parts[1].Kind == "interface" && keys[swtele.InterfaceKey(parts[1].Key)]
				if onPort && f.Severity >= assess.SeverityMedium || len(parts) == 1 && f.Severity >= assess.SeverityHigh {
					out[n] = append(out[n], f.Title)
				}
			}
		}
	}
	return out, nil
}
