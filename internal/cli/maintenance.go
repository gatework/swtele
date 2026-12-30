package cli

import (
	"cmp"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/term"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
)

func (o *atomicOptions) showMaintenance(cmd *cobra.Command, a *app, v *workflow.View, d *swtele.Device, old *workflow.View) error {
	ctx := cmd.Context()
	ttl := nboot.DefaultRuntimeTTL
	if a.res.Environment != nil {
		ttl = cmp.Or(a.res.Environment.RuntimeTTL, ttl)
	}
	opts := workflow.MaintenanceOptions{VLAN: o.vlan, Now: a.decisionTime(), TTL: ttl, Previous: old}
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
	m.Paths, page = networkPage(&o.out, m.Paths)
	if o.target == "" {
		r.Mgmt = ""
	}
	if a.outputFormat(o.out.format) == "json" {
		if !o.detail {
			for i := range m.Paths {
				m.Paths[i].BeforePath = nil
				m.Paths[i].AfterPath = nil
			}
		}
		meta := o.metadata(a, r.Batch)
		meta["page"] = page
		_, next := o.maintenanceNext(r.DeviceKey, r.Batch, page)
		meta["next_action"] = next
		if m.Compare != "" {
			meta["comparison_batch"] = m.Compare
			meta["comparison_status"] = m.Comparison
		}
		return a.invocation.WriteResult(r, meta)
	}
	o.printMaintenance(cmd, a, v, r, page)
	return nil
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
	fmt.Fprintf(w, "新增失联 %d　冗余下降 %d　原有异常 %d　待核 %d　业务连通性未验证\n", m.Lost, m.Degraded, m.Preexisting, m.Unknown)
	if r.PotentialMACs != nil {
		fmt.Fprintf(w, "本地学习 %d 个不同 MAC，不能换算为受影响用户数。\n", *r.PotentialMACs)
	}
	printMaintenanceBundle(w, m, o.detail)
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
	printCodes("风险", m.Risks)
	printCodes("缺证", orderedGaps(m.Gaps))
	if o.detail {
		printMaintenancePaths(w, m, label, printCodes)
	}
	if !a.quiet {
		args, _ := o.maintenanceNext(r.DeviceKey, r.Batch, page)
		fmt.Fprintln(w, "下一步", a.diagnosticCommand(cmd, r.Batch, args...))
	}
}

// Invalid clocks invalidate every recommendation. Keep them visible even
// when the default display only has room for two reasons.
func orderedGaps(gaps []string) []string {
	out := slices.Clone(gaps)
	for i, x := range out {
		if x == "stale_evidence" || x == "invalid_evidence_time" || x == "reused_sample" {
			out[0], out[i] = out[i], out[0]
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
		}
		for _, route := range []struct {
			title string
			hops  []workflow.MaintenanceHop
		}{{"原路径", p.BeforePath}, {"剩余路径", p.AfterPath}} {
			for _, h := range route.hops {
				fmt.Fprintf(w, "  %s　%s %s ↔ %s %s\n", route.title, label(h.From), h.Port, label(h.To), h.PeerPort)
			}
		}
		printCodes("  风险", p.Risks)
		printCodes("  缺证", p.Gaps)
	}
}

func printMaintenanceBundle(w io.Writer, m *workflow.MaintenanceReport, detail bool) {
	if b := m.Bundle; b != nil && b.ActiveBefore != nil && b.ActiveAfter != nil {
		fmt.Fprintf(w, "%s　活动成员 %d → %d", m.Group, *b.ActiveBefore, *b.ActiveAfter)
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

	if detail && m.Bundle != nil {
		for _, item := range m.Bundle.MemberRisks {
			fmt.Fprintln(w, "  剩余成员", item.Port, item.Reason)
		}
	}
}

// Keep the human command and the machine action on the same observation
// and page. Only the local command may repeat a human-readable target.
func (o *atomicOptions) maintenanceNext(key, batch string, page pageMetadata) ([]string, map[string]any) {
	args := []string{"impact", "--device-key", key}
	params := map[string]any{"batch": batch, "device-key": key}
	if o.target != "" {
		args = append(args, "--target", o.target)
	}
	if o.port != "" {
		args = append(args, "--port", o.port)
		params["port"] = o.port
	}
	if o.detail && page.NextOffset == 0 {
		args[0] = "redundancy"
		return args, map[string]any{"operation": "swtele.redundancy", "arguments": params}
	}
	args = append(args, "--maintenance", "--detail")
	params["maintenance"], params["detail"] = true, true
	if o.vlan != 0 {
		args = append(args, "--vlan", strconv.Itoa(o.vlan))
		params["vlan"] = o.vlan
	}
	if o.compare != "" {
		args = append(args, "--compare", o.compare)
		params["compare"] = o.compare
	}
	if page.Limit != 20 {
		args = append(args, "--limit", strconv.Itoa(page.Limit))
		params["limit"] = page.Limit
	}
	offset := page.Offset
	if o.detail {
		offset = page.NextOffset
	}
	if offset > 0 {
		args = append(args, "--offset", strconv.Itoa(offset))
		params["offset"] = offset
	}
	return args, map[string]any{"operation": "swtele.impact", "arguments": params}
}

func maintenanceText(code string) string {
	label := map[string]string{
		"loss": "存在新增断路或直连中断风险", "risk": "检修存在风险", "overload": "原流量超过剩余线速", "unknown": "证据不足，暂不能判断", "preexisting": "检修前已异常", "no_new_blockage": "已核路径未见新增阻断",
		"gateway": "已核实首跳网关", "core_topology": "核心（仅物理拓扑）", "unverified": "未核实目标", "reachable": "有路径", "removed": "对象移除", "blocked": "未找到转发路径", "lost": "路径丢失", "retained": "路径保留", "degraded": "冗余下降",
		"exits_reduced": "可达目标的出口减少", "attachment_unverified": "缺少接入类型或直连对象证据", "vlan_mismatch": "指定 VLAN 与端口不符", "independence_unverified": "缺少证明备用路径独立的证据",
		"path_changed": "原路径经过检修对象", "gateway_unverified": "缺少可核实的同域首跳网关", "gateway_ambiguous": "同一 VLAN 存在多个网关候选", "vlan_unknown": "VLAN 待核", "core_path_lost": "到核心的物理路径丢失", "local_attachment_removed": "本口直连接入会中断", "already_down": "检修前已停用", "shared_transit": "剩余路径共用中间设备", "carriage_unverified": "双向 VLAN 或生成树转发未核实",
		"bundle_lost": "聚合无剩余活动成员", "last_member": "聚合仅剩一个活动成员", "min_links": "剩余成员低于最小链路数", "min_links_unknown": "缺少最小活动链路数", "capacity_reduced": "聚合线速下降", "in_overload": "原入流量超过剩余线速", "out_overload": "原出流量超过剩余线速", "rates_incomplete": "缺少同一窗口的双向速率", "irf_concentrated": "剩余成员集中在同一机框", "stack_split": "堆叠可能分裂", "stack_link_removed": "堆叠链路减少", "lacp_unhealthy": "LACP 状态异常", "survivor_quality": "剩余成员质量异常",
		"invalid_evidence_time": "观测时间无效", "stale_evidence": "观测已过期", "comparison_incomplete": "两批覆盖或观测时钟不可比", "observed_unchanged": "两批已核路径状态相同", "observed_changed": "两批实测路径状态有变化", "paths_unverified": "缺少可验证路径", "traversal_limit": "分析达到上限，结果不完整", "stp_incomplete": "缺少生成树观测", "interfaces_incomplete": "缺少接口运行态", "scope_unverified": "跨网络范围尚未核实",
	}[code]
	if label != "" {
		return label
	}
	return atomicGapText(code) + "（" + term.SingleLine(code) + "）"
}
