package cli

import (
	"cmp"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/term"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/internal/workflow"
)

func (o *atomicOptions) showMaintenance(cmd *cobra.Command, a *app, v *workflow.View, d *swtele.Device, old *workflow.View) error {
	ctx := cmd.Context()
	ttl := nboot.DefaultRuntimeTTL
	if a.res.Environment != nil {
		ttl = cmp.Or(a.res.Environment.RuntimeTTL, ttl)
	}
	opts := workflow.MaintenanceOptions{EachMember: o.eachMember, VLAN: o.vlan, Now: a.decisionTime(), TTL: ttl, Previous: old}
	var err error
	opts.Network, err = a.res.Network(ctx, v.Ledger.At)
	if err != nil {
		return o.readError(err)
	}
	if old != nil {
		opts.PreviousNetwork, err = a.res.Network(ctx, old.Ledger.At)
		if err != nil {
			return o.readError(err)
		}
	}
	r, err := v.Maintenance(ctx, d, o.port, opts)
	if err != nil {
		return o.readError(err)
	}
	m := r.Maintenance
	// This mode pages origin/VLAN/destination rows. Downstream observations
	// retain their counts. The original impact query pages physical neighbors.
	r.Items = []workflow.Exposure{}
	var page pageMetadata
	if o.eachMember {
		m.MemberScenarios, page = networkPage(&o.out, m.MemberScenarios)
	} else {
		m.Paths, page = networkPage(&o.out, m.Paths)
	}
	if m.Historical && m.Compare == "" && bootstrap.ValidEvidenceID(v.RecheckBatch()) {
		m.RecheckBatch = v.RecheckBatch()
	}
	if o.target == "" {
		r.Mgmt = ""
	}
	if a.outputFormat(o.out.format) == "json" {
		if !o.detail {
			for i := range m.Paths {
				m.Paths[i].BeforePath = nil
				m.Paths[i].AfterPath = nil
				m.Paths[i].PreviousPath = nil
			}
		}
		meta := o.metadata(a, r.Batch)
		meta["page"] = page
		next := o.maintenanceNext(a, r, page)
		meta["next_action"] = map[string]any{"operation": next.Operation, "arguments": next.Arguments}
		if m.Compare != "" {
			meta["comparison_batch"] = m.Compare
			meta["comparison_status"] = m.Comparison
		}
		return a.invocation.WriteResult(r, meta)
	}
	o.printMaintenance(cmd, a, v, r, page)
	return reportedStatus(r.ResultStatus())
}

func (o *atomicOptions) printMaintenance(cmd *cobra.Command, a *app, v *workflow.View, r workflow.ExposureReport, page pageMetadata) {
	m := r.Maintenance
	names := map[string]string{}
	if o.target != "" {
		for _, dev := range v.Ledger.Devices() {
			names[swtele.ObservationKey(dev.Identity)] = dev.Name()
		}
	}
	label := func(key string) string { return term.SingleLine(cmp.Or(names[key], key, "待核")) }
	w := a.out()
	if m.Historical {
		fmt.Fprintln(w, "历史回放，仅反映所选批次。")
	}
	fmt.Fprintf(w, "离线检修　%s %s　%s\n", label(r.DeviceKey), term.SingleLine(o.port), maintenanceText(m.Verdict))
	stamp := "未取得"
	if !m.ObservedAt.IsZero() {
		stamp = m.ObservedAt.Format(time.RFC3339)
	}
	fmt.Fprintf(w, "批次 %s　观测 %s　按设备、VLAN 和目标统计\n", term.SingleLine(r.Batch), stamp)
	printMaintenanceCounts(w, r, page, o.eachMember)
	printMaintenanceBundle(w, m.Group, m.Bundle, o.detail)
	if m.PeerBundle != nil {
		printMaintenanceBundle(w, "对端 "+label(m.PeerDeviceKey)+" "+m.PeerGroup, m.PeerBundle, o.detail)
		if m.EffectiveCapacityBefore != nil && m.EffectiveCapacityAfter != nil {
			fmt.Fprintf(w, "两端线速上限 %g → %g Gbit/s\n", float64(*m.EffectiveCapacityBefore)/1e9, float64(*m.EffectiveCapacityAfter)/1e9)
		}
	}
	if m.Compare != "" {
		fmt.Fprintln(w, "对照批次", m.Compare, maintenanceText(m.Comparison))
	}
	printCodes := func(name string, codes []string) {
		if len(codes) == 0 {
			return
		}
		var words []string
		for _, c := range codes {
			words = append(words, maintenanceText(c))
			if !o.detail && len(words) >= 2 {
				break
			}
		}
		fmt.Fprintln(w, name, strings.Join(words, "，"))
	}
	printCodes("实测变化", m.ObservedChanges)
	if m.Compare != "" {
		printObservedBundle(w, "本端", m.PreviousBundle, m.Bundle)
		printObservedBundle(w, "对端", m.PreviousPeerBundle, m.PeerBundle)
	}
	printCodes("风险", m.Risks)
	printCodes("缺证", orderedGaps(m.Gaps))
	if o.eachMember {
		printMemberScenarios(w, m, o.detail, printCodes)
	} else if !o.detail {
		printAffectedVLANs(w, m)
	}
	if o.detail {
		printMaintenancePaths(w, m, label, printCodes)
	}
	if !a.quiet {
		next := o.maintenanceNext(a, r, page)
		batch, _ := next.Arguments["batch"].(string)
		fmt.Fprintln(w, "下一步", a.diagnosticCommand(cmd, batch, o.maintenanceArgs(cmd, next)...))
	}
}

func printMaintenanceCounts(w io.Writer, r workflow.ExposureReport, page pageMetadata, eachMember bool) {
	m := r.Maintenance
	if eachMember && page.Total == 0 || slices.Contains(m.Gaps, "port_unavailable") ||
		slices.Contains(m.Gaps, "aggregate_conflict") || slices.Contains(m.Gaps, "restricted_topology") {
		fmt.Fprintln(w, "检修目标或范围待核，暂无法统计影响。业务连通性未验证")
		if eachMember && m.UnverifiedMembers > 0 {
			fmt.Fprintf(w, "有 %d 个成员待核或未完成。\n", m.UnverifiedMembers)
		}
		return
	}
	if eachMember {
		fmt.Fprintf(w, "逐根推演 %d 个活动成员，另有 %d 个成员待核或未完成。以下统计取最严重的单次结果。\n", page.Total, m.UnverifiedMembers)
	} else {
		fmt.Fprintf(w, "可能波及下游 %d 台设备、%d 个端口。\n", r.Devices, r.Ports)
	}
	fmt.Fprintf(w, "新增失联 %d　冗余下降 %d　原有异常 %d　待核 %d　业务连通性未验证\n", m.Lost, m.Degraded, m.Preexisting, m.Unknown)
	if r.PotentialMACs != nil {
		fmt.Fprintf(w, "本地学习 %d 个不同 MAC，不能换算为受影响用户数。\n", *r.PotentialMACs)
	}
}

// Invalid clocks invalidate every recommendation. Keep them visible even
// when the default display only has room for two reasons.
func orderedGaps(gaps []string) []string {
	out := slices.Clone(gaps)
	// Preserve the specific target problem alongside any clock issue.
	for i, code := range out {
		if code == "port_unavailable" || code == "members_unverified" || code == "aggregate_conflict" {
			out[0], out[i] = out[i], out[0]
			break
		}
	}
	for i, x := range out {
		if x == "stale_evidence" || x == "invalid_evidence_time" || x == "reused_sample" {
			copy(out[1:], out[:i])
			out[0] = x
			break
		}
	}
	return out
}

func printMaintenancePaths(w io.Writer, m *workflow.MaintenanceReport, label func(string) string, printCodes func(string, []string)) {
	for _, p := range m.Paths {
		fmt.Fprintf(w, "%s　VLAN %d　接入口 %d 个　至%s %s　%s → %s　%s\n", label(p.Origin), p.VLAN, p.EdgePorts, maintenanceText(p.Goal), label(p.Destination), maintenanceText(p.Before), maintenanceText(p.After), maintenanceText(p.State))
		if p.ExitsBefore != nil && p.ExitsAfter != nil {
			x, y := p.ExitsBefore, p.ExitsAfter
			fmt.Fprintf(w, "  已核首跳　物理链路 %d → %d　逻辑出口 %d → %d　不同对端 %d → %d\n", x.Links, y.Links, x.Logical, y.Logical, x.Peers, y.Peers)
		}
		if p.SharedTransit != "" {
			fmt.Fprintln(w, "  共用中间设备", label(p.SharedTransit))
		}
		if p.Previous != "" {
			fmt.Fprintln(w, "  对照实测", maintenanceText(p.Previous))
			printCodes("  实测变化", p.ObservedChanges)
			if x, y := p.PreviousExits, p.ExitsBefore; x != nil && y != nil {
				fmt.Fprintf(w, "  两批实测　物理链路 %d → %d　逻辑出口 %d → %d　不同对端 %d → %d\n", x.Links, y.Links, x.Logical, y.Logical, x.Peers, y.Peers)
			}
		}
		for _, route := range []struct {
			title string
			hops  []workflow.MaintenanceHop
		}{{"对照路径", p.PreviousPath}, {"原路径", p.BeforePath}, {"剩余路径", p.AfterPath}} {
			for _, h := range route.hops {
				fmt.Fprintf(w, "  %s　%s %s ↔ %s %s\n", route.title, label(h.From), h.Port, label(h.To), h.PeerPort)
			}
		}
		printCodes("  风险", p.Risks)
		printCodes("  缺证", p.Gaps)
	}
}

func printMaintenanceBundle(w io.Writer, group string, b *workflow.BundleAssessment, detail bool) {
	if b != nil && b.ActiveBefore != nil && b.ActiveAfter != nil {
		fmt.Fprintf(w, "%s　活动成员 %d → %d", group, *b.ActiveBefore, *b.ActiveAfter)
		if b.MinLinks != nil {
			fmt.Fprintf(w, "　至少需 %d 条", *b.MinLinks)
		}
		if b.CapacityBefore != nil && b.CapacityAfter != nil {
			fmt.Fprintf(w, "　线速上限 %g → %g Gbit/s", float64(*b.CapacityBefore)/1e9, float64(*b.CapacityAfter)/1e9)
		}
		if b.InBPS != nil {
			fmt.Fprintf(w, "　原入 %g Gbit/s", *b.InBPS/1e9)
		}
		if b.OutBPS != nil {
			fmt.Fprintf(w, "　原出 %g Gbit/s", *b.OutBPS/1e9)
		}
		fmt.Fprintln(w)
	}

	if detail && b != nil {
		for _, item := range b.MemberRisks {
			fmt.Fprintln(w, "  剩余成员", item.Port, maintenanceText(item.Reason))
		}
	}
}

func (o *atomicOptions) maintenanceNext(a *app, r workflow.ExposureReport, page pageMetadata) workflow.Action {
	input := map[string]any{"environment": a.environment, "each-member": o.eachMember, "detail": o.detail}
	if o.vlan != 0 {
		input["vlan"] = o.vlan
	}
	if o.compare != "" {
		input["compare"] = o.compare
	}
	if page.Limit != 20 {
		input["limit"] = page.Limit
	}
	if page.Offset > 0 {
		input["offset"] = page.Offset
	}
	return r.MaintenanceAction(input, page.NextOffset)
}

func (o *atomicOptions) maintenanceArgs(cmd *cobra.Command, next workflow.Action) []string {
	args := []string{strings.TrimPrefix(next.Operation, "swtele.")}
	short := cmd.Name() == "maintenance" && next.Operation == "swtele.impact"
	if short {
		args[0] = "maintenance"
	}
	if o.target != "" {
		args = append(args, "--target", o.target)
	}
	for _, name := range []string{"device-key", "port", "maintenance", "each-member", "detail", "vlan", "compare", "limit", "offset"} {
		value, ok := next.Arguments[name]
		if !ok || short && name == "maintenance" {
			continue
		}
		args = append(args, "--"+name)
		if value != true {
			args = append(args, fmt.Sprint(value))
		}
	}
	return args
}

var maintenanceLabels = map[string]string{
	"port_unavailable":         "此批次未确认指定的物理端口或聚合组，请先核对已确认的邻接端口",
	"aggregate_conflict":       "端口所属的聚合组不一致，请核对成员清单",
	"members_unverified":       "未找到可核实的聚合活动成员，请核对组名与成员清单",
	"member_state_unknown":     "成员身份或活动状态待核",
	"peer_bundle_unverified":   "缺少两端聚合成员对应证据",
	"peer_bundle_conflict":     "两端聚合成员不一致",
	"lacp_unverified":          "缺少 LACP 双方同步及收发状态",
	"capacity_unknown":         "缺少成员线速",
	"members_changed":          "活动成员变化",
	"min_links_changed":        "最小成员数变化",
	"edge_ports_changed":       "接入口数量变化",
	"capacity_increased":       "线速上限增加",
	"reachability_changed":     "可达性变化",
	"exits_increased":          "可达出口增加",
	"redundancy_reduced":       "实测冗余下降",
	"redundancy_increased":     "实测冗余增加",
	"reused_sample":            "采样沿用旧记录",
	"time_not_advanced":        "缺少独立的新观测",
	"device_changed":           "设备身份已变化",
	"object_changed":           "检修对象已变化",
	"protocol_down":            "协议状态为关闭",
	"half_duplex":              "端口为半双工",
	"rx_power":                 "收光异常",
	"flap":                     "端口抖动",
	"loss":                     "存在新增断路或直连中断风险",
	"risk":                     "检修存在风险",
	"overload":                 "原流量超过剩余线速",
	"unknown":                  "证据不足，暂不能判断",
	"preexisting":              "检修前已异常",
	"no_new_blockage":          "已核路径未见新增阻断",
	"gateway":                  "已核实首跳网关",
	"core_topology":            "核心（仅物理拓扑）",
	"unverified":               "未核实目标",
	"reachable":                "有路径",
	"removed":                  "对象移除",
	"blocked":                  "未找到转发路径",
	"lost":                     "路径丢失",
	"retained":                 "路径保留",
	"degraded":                 "冗余下降",
	"exits_reduced":            "可达目标的出口减少",
	"attachment_unverified":    "缺少接入类型或直连对象证据",
	"vlan_mismatch":            "指定 VLAN 与端口不符",
	"independence_unverified":  "缺少证明备用路径独立的证据",
	"path_changed":             "转发路径变化",
	"gateway_unverified":       "缺少可核实的同域首跳网关",
	"gateway_ambiguous":        "同一 VLAN 存在多个网关候选",
	"vlan_unknown":             "VLAN 待核",
	"core_path_lost":           "到核心的物理路径丢失",
	"local_attachment_removed": "本口直连接入会中断",
	"already_down":             "检修前已停用",
	"shared_transit":           "剩余路径共用中间设备",
	"carriage_unverified":      "双向 VLAN 或生成树转发未核实",
	"bundle_lost":              "聚合无剩余活动成员",
	"last_member":              "聚合仅剩一个活动成员",
	"min_links":                "剩余成员低于最小链路数",
	"min_links_unknown":        "缺少最小活动链路数",
	"capacity_reduced":         "聚合线速下降",
	"in_overload":              "原入流量超过剩余线速",
	"out_overload":             "原出流量超过剩余线速",
	"rates_incomplete":         "缺少同一窗口的双向速率",
	"irf_concentrated":         "剩余成员集中在同一机框",
	"stack_split":              "堆叠可能分裂",
	"stack_link_removed":       "堆叠链路减少",
	"lacp_unhealthy":           "LACP 状态异常",
	"survivor_quality":         "剩余成员质量异常",
	"invalid_evidence_time":    "观测时间无效",
	"stale_evidence":           "观测已过期",
	"comparison_incomplete":    "两批覆盖或观测时钟不可比",
	"observed_unchanged":       "两批已核路径状态相同",
	"observed_changed":         "两批实测路径状态有变化",
	"paths_unverified":         "缺少可验证路径",
	"traversal_limit":          "分析达到上限，结果不完整",
	"stp_incomplete":           "缺少当前 VLAN 的生成树状态，请核对对应实例和离线回显",
	"interfaces_incomplete":    "缺少接口运行态",
	"scope_unverified":         "跨网络范围尚未核实",
}

func maintenanceText(code string) string {
	label := maintenanceLabels[code]
	if label != "" {
		return label
	}
	if suffix, ok := strings.CutPrefix(code, "peer_"); ok {
		return "对端" + maintenanceText(suffix)
	}
	return atomicGapText(code) + "（" + term.SingleLine(code) + "）"
}

func printObservedBundle(w io.Writer, side string, previous *workflow.ObservedBundle, current *workflow.BundleAssessment) {
	if previous == nil || current == nil {
		return
	}
	fmt.Fprintf(w, "%s实测活动成员 %v → %v", side, previous.Members, current.ActivePorts)
	if previous.Capacity != nil && current.CapacityBefore != nil {
		fmt.Fprintf(w, "　线速上限 %g → %g Gbit/s", float64(*previous.Capacity)/1e9, float64(*current.CapacityBefore)/1e9)
	}
	fmt.Fprintln(w)
}

func printMemberScenarios(w io.Writer, m *workflow.MaintenanceReport, detail bool, printCodes func(string, []string)) {
	for _, row := range m.MemberScenarios {
		fmt.Fprintf(w, "移除 %s　%s　失联 %d，冗余下降 %d，待核 %d", row.Port, maintenanceText(row.Verdict), row.Lost, row.Degraded, row.Unknown)
		if row.ActiveAfter != nil {
			fmt.Fprintf(w, "　本端剩 %d 条", *row.ActiveAfter)
		}
		if row.PeerActiveAfter != nil {
			fmt.Fprintf(w, "　对端剩 %d 条", *row.PeerActiveAfter)
		}
		if row.EffectiveCapacityAfter != nil {
			fmt.Fprintf(w, "　两端线速上限 %g Gbit/s", float64(*row.EffectiveCapacityAfter)/1e9)
		} else if row.CapacityAfter != nil {
			fmt.Fprintf(w, "　本端线速上限 %g Gbit/s", float64(*row.CapacityAfter)/1e9)
		}
		fmt.Fprintln(w)
		if detail {
			printCodes("  风险", row.Risks)
			printCodes("  缺证", row.Gaps)
			printCodes("  实测变化", row.ObservedChanges)
		}
	}
}

func printAffectedVLANs(w io.Writer, m *workflow.MaintenanceReport) {
	var lost, unknown []int
	for _, p := range m.Paths {
		if p.VLAN == 0 {
			continue
		}
		switch p.State {
		case "lost":
			lost = append(lost, p.VLAN)
		case "unknown":
			unknown = append(unknown, p.VLAN)
		}
	}
	for _, group := range []struct {
		title string
		vlans []int
	}{{"本页新增失联", lost}, {"本页待核", unknown}} {
		if len(group.vlans) == 0 {
			continue
		}
		slices.Sort(group.vlans)
		fmt.Fprintln(w, group.title, "VLAN", slices.Compact(group.vlans))
	}
}
