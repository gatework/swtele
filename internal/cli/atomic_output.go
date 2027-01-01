package cli

import (
	"cmp"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/term"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/internal/workflow"
)

func (o *atomicOptions) metadata(a *app, batch string) map[string]any {
	meta := map[string]any{"batch": batch}
	if o.target != "" {
		meta["environment"] = a.res.EnvironmentName()
	}
	return meta
}

func publicCollectionID(id string) string {
	if bootstrap.ValidEvidenceID(id) {
		return id
	}
	return ""
}

func publicRef(ref *workflow.ObservationRef) {
	ref.Mgmt = ""
	ref.Port = workflow.PublicPort(ref.Port)
	ref.CollectionID = publicCollectionID(ref.CollectionID)
}

func publicEnd(end *workflow.NetworkEnd) {
	publicRef(&end.ObservationRef)
	end.Role = workflow.PublicRole(end.Role)
}

func (o *atomicOptions) network(cmd *cobra.Command, a *app, v *workflow.View, d *swtele.Device) error {
	var result any
	var page pageMetadata
	switch cmd.Name() {
	case "dependencies":
		r := v.Dependencies(d, o.port, o.depth, o.direction)
		r.Items, page = networkPage(&o.out, r.Items)
		if o.target == "" {
			r.Mgmt = ""
			for i := range r.Items {
				publicEnd(&r.Items[i].From)
				publicEnd(&r.Items[i].To)
			}
		}
		result = r
	case "redundancy":
		r := v.Redundancy(d, o.port)
		r.Items, page = networkPage(&o.out, r.Items)
		if o.target == "" {
			r.Mgmt = ""
			for i := range r.Items {
				x := &r.Items[i]
				x.Port = workflow.PublicPort(x.Port)
				switch x.Technology {
				case swtele.StackIRF, swtele.StackVPC, swtele.StackHA:
				default:
					x.Technology = ""
				}
			}
		}
		result = r
	case "impact":
		r := v.Exposure(d, o.port, o.depth)
		r.Items, page = networkPage(&o.out, r.Items)
		if o.target == "" {
			r.Mgmt = ""
			for i := range r.Items {
				publicEnd(&r.Items[i].NetworkEnd)
			}
		}
		result = r
	default:
		return invalid("未知查询")
	}
	if a.outputFormat(o.out.format) == "json" {
		meta := o.metadata(a, v.Ledger.Batch)
		meta["page"] = page
		return a.invocation.WriteResult(result, meta)
	}
	return o.printNetwork(cmd, a, result, page)
}

func networkPage[T any](o *outFlags, rows []T) ([]T, pageMetadata) {
	start, end, page := o.page(len(rows), false)
	return rows[start:end], page
}

func (o *atomicOptions) printNetwork(cmd *cobra.Command, a *app, result any, page pageMetadata) error {
	var scope workflow.NetworkScope
	var rows []string
	switch r := result.(type) {
	case workflow.DependencyReport:
		scope = r.NetworkScope
		rows = append(rows, "只列双向确认的物理邻接。方向按角色推断，实际转发路径待核实。")
		for _, x := range r.Items {
			dir := map[string]string{"upstream": "上游", "downstream": "下游", "unknown": "方向未知"}[x.Direction]
			rows = append(rows, fmt.Sprintf("第 %d 跳　%s %s → %s %s　%s", x.Depth, cmp.Or(x.From.Mgmt, x.From.DeviceKey), x.From.Port, cmp.Or(x.To.Mgmt, x.To.DeviceKey), x.To.Port, dir))
		}
	case workflow.RedundancyReport:
		scope = r.NetworkScope
		rows = append(rows, "容量按活动成员线速合计，备用路径与可用带宽须另行验证。")
		if r.UpstreamPeers != nil {
			rows = append(rows, fmt.Sprintf("观测到 %d 台不同的直连上游设备", *r.UpstreamPeers))
		}
		for _, x := range r.Items {
			rows = append(rows, redundancyLine(x))
		}
	case workflow.ExposureReport:
		scope = r.NetworkScope
		if r.Devices == 0 && len(scope.Gaps) != 0 {
			rows = append(rows, "证据不足，尚不能确定下游影响范围。")
		} else {
			rows = append(rows, fmt.Sprintf("已识别可能波及的下游设备 %d 台、端口 %d 个。实际用户影响待核实。", r.Devices, r.Ports))
		}
		if r.PotentialMACs != nil {
			rows = append(rows, fmt.Sprintf("本地学习的不同 MAC 共 %d 个", *r.PotentialMACs))
		}
		for _, x := range r.Items {
			rows = append(rows, fmt.Sprintf("第 %d 跳　%s %s　%s", x.Depth, cmp.Or(x.Mgmt, x.DeviceKey), x.Port, x.Role))
		}
	default:
		return invalid("未知结果")
	}
	w := a.out()
	fmt.Fprintln(w, term.SingleLine(strings.TrimSpace(cmp.Or(scope.Mgmt, scope.DeviceKey)+" "+scope.Port)), "　批次", term.SingleLine(scope.Batch))
	for _, row := range rows {
		fmt.Fprintln(w, term.SingleLine(row))
	}
	if page.Returned == 0 {
		fmt.Fprintln(w, "本页没有符合条件的记录。")
	}
	printAtomicGaps(a, scope.Gaps)
	if page.NextOffset != 0 && !a.quiet {
		args := []string{cmd.Name(), "--device-key", scope.DeviceKey, "--offset", strconv.Itoa(page.NextOffset)}
		if o.target != "" {
			args = append(args, "--target", o.target)
		}
		if o.port != "" {
			args = append(args, "--port", o.port)
		}
		args = append(args, changedArgs(cmd, "direction", "depth", "limit")...)
		fmt.Fprintln(w, "下一步", a.diagnosticCommand(cmd, scope.Batch, args...))
	}
	return reportedStatus(scope.ResultStatus())
}

func redundancyLine(x workflow.Redundancy) string {
	name := "聚合 " + x.Port
	if x.Kind == "stack" {
		if x.Members == 0 {
			return fmt.Sprintf("堆叠共 %d 台，缺少堆叠链路观测。", x.StackMembers)
		}
		name = fmt.Sprintf("堆叠成员 %d 端口 %d", x.Member, x.StackPort)
		if x.StackPort == 0 {
			name = fmt.Sprintf("堆叠成员 %d 物理口 %s（堆叠端口归属未核）", x.Member, x.Port)
		}
	}
	state := map[string]string{"unknown": "待核实", "lost": "无活动成员", "degraded": "成员减少", "single": "单成员", "multiple": "多成员"}[x.State]
	active := "未知"
	if x.Active != nil {
		active = strconv.Itoa(*x.Active)
	}
	line := fmt.Sprintf("%s　%s　活动 %s/%d", name, state, active, x.Members)
	if x.CapacityBPS != nil {
		line += fmt.Sprintf("　合计 %d bit/s", *x.CapacityBPS)
	}
	return line
}

func printMeasurement(a *app, m workflow.Measurement) {
	w := a.out()
	fmt.Fprintln(w, term.SingleLine(strings.TrimSpace(cmp.Or(m.Current.Mgmt, m.Current.DeviceKey)+" "+m.Current.Port)), m.Metric)
	sample := func(label string, s workflow.MeasurementSample) {
		value, at := "未知", "未知"
		if !s.ObservedAt.IsZero() {
			at = s.ObservedAt.Format(time.RFC3339Nano)
		}
		switch {
		case s.Counter != nil:
			value = strconv.FormatUint(*s.Counter, 10)
		case s.Gauge != nil:
			value = strconv.FormatFloat(*s.Gauge, 'f', -1, 64)
		}
		unit := m.Unit
		if unit == "packets" {
			unit = "个报文"
		}
		fmt.Fprintf(w, "%s %s %s　观测 %s　批次 %s\n", label, value, unit, at, term.SingleLine(s.Batch))
		if s.WindowSeconds > 0 {
			fmt.Fprintf(w, "速率统计窗口 %g 秒\n", s.WindowSeconds)
		}
		if s.SinceClearSeconds != nil {
			fmt.Fprintf(w, "距上次清零 %g 秒\n", *s.SinceClearSeconds)
		}
	}
	if m.Previous != nil {
		sample("对照", *m.Previous)
	}
	sample("目标", m.Current)
	switch {
	case m.Reset:
		fmt.Fprintln(w, "计数器回退或已清零，不能据此判断恢复。")
	case m.Delta != nil:
		fmt.Fprintf(w, "两次观测间隔 %g 秒，增长 %d\n", m.ElapsedSeconds, *m.Delta)
	case m.Change != nil:
		fmt.Fprintf(w, "两次观测间隔 %g 秒，变化 %+.6g %s\n", m.ElapsedSeconds, *m.Change, m.Unit)
	}
	printAtomicGaps(a, m.Gaps)
}

func printAtomicGaps(a *app, gaps []string) {
	for _, code := range gaps {
		if code == "counter_reset" {
			continue // Already explained next to the readings.
		}
		gap, prior := strings.CutPrefix(code, "previous_")
		label := "证据不足"
		if prior {
			label = "对照批次证据不足"
		}
		fmt.Fprintf(a.out(), "%s　%s（%s）\n", label, atomicGapText(gap), term.SingleLine(code))
	}
}

func atomicGapText(code string) string {
	switch code {
	case "lacp_unverified":
		return "缺少双端 LACP 同步与收发标志"
	case "config_time_unknown", "observation_skew":
		return "配置或接口缺少可信观测时间，需重新取得同一时间窗口内的证据"
	case "inherited_config", "not_requested_config":
		return "配置来自历史批次，请核实本轮采集范围"
	case "backup_failed":
		return "本次配置备份未完成，请核对采集回执"
	case "config_port_missing", "config_port_conflict":
		return "配置中缺少可唯一匹配的端口，请核对接口名和采集范围"
	case "unsupported":
		return "平台尚不支持相应解析，备份与运行态可单独复核"
	case "config_time_not_advanced", "config_reused":
		return "两次配置观测时间未推进，无法判定变更"
	case "device_changed", "identity_mismatch", "device_missing":
		return "设备身份不符或缺少该设备的观测"
	case "module_changed":
		return "光模块已更换，请重新建立基线"
	case "value_missing", "not_requested", "failed", "partial", "out_of_scope":
		return "未取得完整指标，请核对采集范围和回执"
	case "time_not_advanced", "reused_sample":
		return "没有新的观测，请等待下一次有效采样"
	case "rate_window_incomparable":
		return "速率统计窗口缺失或不一致，无法比较"
	case "port_missing", "port_unavailable", "port_incomplete", "interface_evidence_missing":
		return "请核对接口名和接口观测"
	case "aggregates_incomplete", "member_state_unknown", "redundancy_unverified", "capacity_unknown":
		return "请核对聚合成员、选中状态和链路速率"
	case "stack_incomplete", "stack_links_unavailable", "stack_links_incomplete":
		return "堆叠成员或链路状态不完整"
	case "direction_unknown":
		return "两端角色不足以判断上下游"
	case "mac_incomplete":
		return "本地 MAC 学习记录缺失或采样时间不一致"
	case "traversal_limit", "restricted_topology":
		return "只覆盖部分拓扑，请缩小范围复核"
	default:
		for _, name := range []string{"admin", "mode", "pvid", "allowed", "aggregate"} {
			if reason, ok := strings.CutPrefix(code, name+"_"); ok {
				if reason == "observation_skew" {
					return intentField(name) + "的观测时间超出对比窗口"
				}
				return intentField(name) + "缺少可比较的观测"
			}
		}
		if strings.HasPrefix(code, "neighbor") {
			return "请核对两端邻居通告及其观测时间"
		}
		return "请核对采集回执和观测时间"
	}
}
