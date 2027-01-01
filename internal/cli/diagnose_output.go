package cli

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/term"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/diagnosis"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/path"
)

func (a *app) diagnosticCommand(cmd *cobra.Command, batch string, args ...string) string {
	words := append(a.commandPrefix(), args...)
	environment := a.environment
	if environment == "" && a.res != nil && a.res.Environment != nil {
		environment = a.res.Environment.Name
	}
	if environment != "" {
		words = append(words, "--environment", environment)
	}
	if a.config != "" {
		words = append(words, "--settings", a.config)
	}
	if a.envFile != "" {
		words = append(words, "--env-file", a.envFile)
	}
	if a.noSettings {
		words = append(words, "--no-settings")
	}
	if batch != "" {
		words = append(words, "--batch", batch)
	}
	if a.offline {
		words = append(words, "--offline")
	}
	for _, name := range []string{"select", "exclude"} {
		if cmd == nil || !cmd.Flags().Changed(name) {
			continue
		}
		terms, _ := cmd.Flags().GetStringArray(name)
		for _, term := range terms {
			words = append(words, "--"+name, term)
		}
	}
	return term.ShellCommand(words)
}

func (a *app) diagnosticCommands(cmd *cobra.Command, d *diagnosticSnapshot, o diagnosticOptions) ([]string, []workflow.Action) {
	if d.ambiguous {
		return a.diagnosticChoices(cmd, d, o)
	}
	var commands []string
	filterParams := map[string]any{}
	var filters []string
	for _, name := range []string{"scope", "site", "vrf", "vlan"} {
		if cmd.Flags().Changed(name) {
			value := cmd.Flags().Lookup(name).Value.String()
			filterParams[name] = value
			filters = append(filters, "--"+name, value)
		}
	}
	if o.filter.vlan != 0 {
		filterParams["vlan"] = o.filter.vlan
	}
	var actions []workflow.Action
	var previous string
	if prior := d.s.v.ComparisonBase(); prior != nil {
		previous = prior.Ledger.Batch
	}
	filtered := len(filters) > 0 || cmd.Flags().Changed("select") || cmd.Flags().Changed("exclude")
	for _, step := range workflow.DiagnosticSteps(o.Request, o.target, d.result.Batch, previous, d.result.Locations, d.result.Report, filtered) {
		if step.Batch == "" {
			continue
		}
		step.DeviceKey = diagnosticDeviceKey(d.s.v, step)
		commands = append(commands, a.diagnosticCommand(cmd, step.Batch, diagnosticArgs(step, filters)...))
		action := step.Action(filterParams)
		a.bindActionScope(cmd, d.s, action.Arguments)
		for _, i := range step.Hypotheses {
			h := &d.result.Hypotheses[i]
			h.ActionIndexes = append(h.ActionIndexes, len(actions))
		}
		actions = append(actions, action)
	}
	if !o.collect && !a.offline && a.batch == "" && d.result.ResultStatus() == "partial" && d.canPreview(o) {
		args := []string{"diag", o.target, "--symptom", o.Symptom, "--collect", "--dry-run"}
		if o.Device {
			args = append(args, "--device")
		}
		if o.Port != "" {
			args = append(args, "--port", o.Port)
		}
		if o.To != "" {
			args = append(args, "--to", o.To)
		}
		commands = append(commands, a.diagnosticCommand(cmd, "", append(args, filters...)...))
	}
	return commands, actions
}

func (a *app) bindActionScope(cmd *cobra.Command, s *session, params map[string]any) {
	if s.r.Environment != nil && a.env.boundEnvironment == nil {
		params["environment"] = s.r.Environment.Name
	}
	for _, name := range []string{"select", "exclude"} {
		// Do not broaden an exact selector by appending another include.
		if _, set := params[name]; !set && cmd.Flags().Changed(name) {
			terms, _ := cmd.Flags().GetStringArray(name)
			params[name] = terms
		}
	}
}

// Only the exact-object operations accept a device identity guard. Never
// derive one for an endpoint or from a different publication.
func diagnosticDeviceKey(v *workflow.View, step workflow.DiagnosticStep) string {
	switch step.Operation {
	case "intent", "drift", "measurement", "dependencies", "redundancy", "impact":
		ip, err := netip.ParseAddr(step.Target)
		if err == nil && step.Batch != "" && v.Ledger.Batch == step.Batch {
			if dev := v.Ledger.ByMgmt(ip); dev != nil {
				return swtele.ObservationKey(dev.Identity)
			}
		}
	}
	return ""
}

func diagnosticArgs(s workflow.DiagnosticStep, filters []string) []string {
	args := append(strings.Split(s.Operation, "."), s.Target)
	if s.To != "" {
		args = append(args, s.To)
	}
	switch s.Operation {
	case "locate":
		args = append(append(args, "--why"), filters...)
	case "path":
		args = append(args, "--detail")
	}
	if s.Port != "" {
		args = append(args, "--port", s.Port)
	}
	if s.Metric != "" {
		args = append(args, "--metric", s.Metric)
	}
	if s.Compare != "" {
		args = append(args, "--compare", s.Compare)
	}
	if s.DeviceKey != "" {
		args = append(args, "--device-key", s.DeviceKey)
	}
	return args
}

func (d *diagnosticSnapshot) canPreview(o diagnosticOptions) bool {
	// Pinned reads do not open today's inventory. Only propose a preview
	// when the ledger itself establishes the objects to inspect.
	hosts, err := d.locationHosts(o)
	return err == nil && d.checkScope(hosts) == nil
}

func (a *app) printDiagnosis(r diagnosticResult, detail bool) {
	line := func(format string, args ...any) { fmt.Fprintln(a.out(), term.SingleLine(fmt.Sprintf(format, args...))) }
	symptoms := map[string]string{"auto": "自动诊断", "offline": "离线", "slow": "网速慢", "loss": "丢包", "intermittent": "间歇掉线"}
	line("%s · %s　%s", r.Target, symptoms[r.Request.Symptom], r.Summary)
	if r.Batch != "" {
		line("台账 %s　%s", r.Batch, r.At.UTC().Format(time.RFC3339))
	}
	if slices.ContainsFunc(r.Locations, func(e diagnosticEnd) bool { return e.Confidence == locate.Ambiguous }) {
		printDiagnosticChoices(r, detail, line)
		return
	}
	if r.Impact != nil {
		line("影响范围 %s", r.Impact.Summary)
	}
	printDiagnosticRoute(r, detail, line)
	for i, item := range r.Issues {
		if !detail && i == 3 {
			line("另有 %d 项，使用 --detail 展开", len(r.Issues)-i)
			break
		}
		state := ""
		if item.Silenced {
			state = "（通知已静默）"
		}
		line("[%s] %s %s　%s%s　%s", item.Rank.Priority, findingField(item.Finding, "mgmt"), item.Rank.Port, item.Finding.Title, state, item.Finding.Detail)
		if detail {
			line("  优先级依据 %s　%s", strings.Join(item.Rank.Reasons, "，"), item.Rank.Impact)
		}
	}
	for i, h := range r.Hypotheses {
		if !detail && i > 0 {
			break
		}
		line("可能原因 %s　核实方法 %s", h.Cause, h.Verify)
		if detail {
			line("  依据 %s　反证与限制 %s", h.Support, h.Counterevidence)
		}
	}
	for _, gap := range r.Gaps {
		if gap != r.Summary && (r.Path == nil || gap != r.Path.Reason) {
			line("待核实 %s", gap)
		}
	}
	printDiagnosticChecks(r.Checks, detail, line)
	printDiagnosticStages(r, detail, line)
	printDiagnosticActions(r, detail, line)
}

func printDiagnosticChoices(r diagnosticResult, detail bool, line diagnosticLine) {
	printDiagnosticCandidates(r.Locations, detail, line)
	if len(r.Commands) == 1 && len(r.Actions) == 1 && r.Actions[0].Operation == "swtele.locate" {
		line("下一步 %s", r.Commands[0])
		return
	}
	if len(r.Commands) > 0 {
		line("请确认目标后选择一条命令复查")
		for i, command := range r.Commands {
			if !detail && i == 5 {
				line("使用 --detail 查看更多范围")
				break
			}
			line("  限定范围 %s", command)
		}
	} else if r.Request.Device {
		line("请用 --site 限定站点，或用候选管理 IP 并指定 --device")
	} else {
		line("请用 --site、--scope、--vlan 或 --vrf 限定范围后复查")
	}
}

func printDiagnosticActions(r diagnosticResult, detail bool, line diagnosticLine) {
	if detail {
		for _, cmd := range r.Commands {
			line("下一步 %s", cmd)
		}
		return
	}
	// Only linked reads have a pinned batch. The optional live preview
	// at the end of the command list requires an explicit detailed view.
	for i, action := range r.Actions {
		if i < len(r.Commands) && action.Arguments["batch"] != nil {
			line("下一步 %s", r.Commands[i])
			return
		}
	}
}

func printDiagnosticCandidates(ends []diagnosticEnd, detail bool, line diagnosticLine) {
	for _, e := range ends {
		line("定位 %s　%s", e.Query, e.Conclusion)
		for i, p := range e.Candidates {
			if !detail && i == 5 {
				line("另有 %d 个候选，使用 --detail 展开", len(e.Candidates)-i)
				break
			}
			line("  候选 %s %s %s", p.Device, p.Mgmt, p.Port)
		}
	}
}

type diagnosticLine func(string, ...any)

func printDiagnosticRoute(r diagnosticResult, detail bool, line diagnosticLine) {
	for _, e := range r.Locations {
		msg := e.Conclusion
		if p := e.Attachment; p != nil {
			msg += "　" + p.Device + " " + p.Port
		}
		if e.Batch != r.Batch {
			msg += "　定位批次 " + e.Batch
		}
		line("定位 %s　%s", e.Query, msg)
		if detail {
			for _, p := range e.Candidates {
				line("  候选 %s %s", p.Device, p.Port)
			}
		}
	}
	if p := r.Path; p != nil {
		label := pathStatusText[p.Status]
		if p.Unchecked && p.Status == path.Found {
			label = "已找到拓扑，转发待核实"
		}
		switch {
		case len(p.Routes) > 0:
			line("三层路径 %s，%d 条路由分支，业务可达性需实测　%s", label, len(p.Routes), p.Reason)
		case len(p.Hops) > 0:
			line("拓扑路径 %s，%d 跳，业务可达性需实测　%s", label, len(p.Hops), p.Reason)
		default:
			line("路径 %s　%s", label, p.Reason)
		}
		if detail {
			printDiagnosticBranches(p, line)
		}
	}
}

func printDiagnosticBranches(p *diagnosticPath, line diagnosticLine) {
	rows, gaps := traceRows(path.Result{Hops: p.Hops, FromBranches: p.FromBranches, ToBranches: p.ToBranches})
	for _, h := range rows {
		line("  %s %s　%s → %s", h.section, h.Name, h.In, h.Out)
	}
	for _, gap := range gaps {
		line("  %s", gap)
	}
	for i, branch := range p.Routes {
		for _, step := range branch.Steps {
			line("  三层 %d %s %s　查 %s，匹配 %s，%s", i+1, step.Device, step.VRF, step.Lookup, step.Prefix, routeDecision(step.NextHop))
		}
		line("  三层 %d %s %s　%s", i+1, branch.Stop.Device, branch.Stop.VRF, branch.Stop.Reason)
	}
}

var diagnosticLabels = map[string]string{
	"interfaces": "接口状态", "neighbors": "邻居", "aggregates": "链路聚合", "rates": "端口速率", "counters": "接口计数器", "optics": "光模块",
	"logs": "设备日志", "flap": "接口抖动", "memory": "内存", "environment": "硬件环境", "stack": "堆叠", "version": "运行时长",
	"cpu": "CPU", "mad": "多主检测", "stp": "生成树", "ospf": "OSPF", "bgp": "BGP", "forwarding": "转发表",
}

func printDiagnosticChecks(checks []diagnosis.CheckResult, detail bool, line diagnosticLine) {
	var gaps []string
	for _, c := range checks {
		if label := diagnosticLabels[c.Name]; label != "" {
			c.Name = label
		}
		if !detail && c.State == diagnosis.Unknown {
			if !slices.Contains(gaps, c.Name) {
				gaps = append(gaps, c.Name)
			}
			continue
		}
		if !detail && c.State != diagnosis.Abnormal {
			continue
		}
		stamp := ""
		if !c.At.IsZero() {
			stamp = c.At.UTC().Format(time.RFC3339)
		}
		line("  %s %s　%s %s　%s", c.Subject.Device, c.Subject.Port, c.Name, c.Detail, stamp)
	}
	if len(gaps) > 0 {
		line("证据不足 %s，使用 --detail 查看原因", strings.Join(gaps, "、"))
	}
}

func printDiagnosticStages(r diagnosticResult, detail bool, line diagnosticLine) {
	states := map[string]string{"recovered": "原问题复核通过，业务仍需实测", "improved": "部分改善，仍有异常", "planned": "预览", "conditional": "待重新定位后确定", "collected": "已补采", "partial": "补采不完整", "failed": "检查失败", "reused": "复用已有证据，无新样本", "incomplete": "复核证据不足", "rechecked": "已重新检查", "located": "已定位并检查，缺少同一对象的旧样本", "target_changed": "诊断对象变化，无法比较", "not_comparable": "不可比", "new": "新增", "persistent": "仍存在", "escalated": "风险升级", "cleared": "该项复核通过"}
	for _, stage := range r.Stages {
		name := "运行检查"
		if stage.Step == "locate" {
			name = "重新定位"
		}
		line("%s　%s　%s", name, states[stage.Status], stage.Batch)
		for _, row := range stage.Devices {
			outcome := ""
			switch {
			case slices.Contains(stage.Failed, row.Mgmt):
				outcome = "（采集失败）"
			case slices.Contains(stage.Partial, row.Mgmt):
				outcome = "（证据不完整）"
			}
			line("  %s%s　需采集 %v　复用 %v　不支持 %v", row.Mgmt, outcome, row.Pending, row.Reused, row.Unsupported)
			if detail && len(row.Commands) > 0 {
				line("  只读命令 %s", strings.Join(row.Commands, "，"))
			}
		}
	}
	if r.Review != nil {
		printDiagnosticReview(r.Review, detail, states, line)
	}
}

func printDiagnosticReview(review *diagnosticReview, detail bool, states map[string]string, line diagnosticLine) {
	line("复核 %s　%s → %s", states[review.Status], review.Before, review.After)
	if review.BeforeBatch != "" {
		line("复核批次 %s → %s", review.BeforeBatch, review.AfterBatch)
	}
	for i, change := range review.Changes {
		if !detail && i == 3 {
			line("另有 %d 项复核明细，使用 --detail 展开", len(review.Changes)-i)
			break
		}
		line("  %s %s　%s　%s", change.Mgmt, change.Port, change.Rule, states[change.Status])
		if v := change.ConfigChange; v != nil {
			line("    同期配置变更　%s %s → %s（因果关系待核实）", intentField(v.Field), v.Before, v.After)
		}
		if detail && change.BeforeDetail != "" {
			line("    原始观测 %s", change.BeforeDetail)
		}
		if detail && change.AfterDetail != "" {
			line("    当前观测 %s", change.AfterDetail)
		}
	}
}
