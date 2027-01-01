package cli

import (
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/term"
	"github.com/gatework/swtele/alert"
	"github.com/gatework/swtele/internal/workflow"
)

type dutyOptions struct {
	triageOptions
	output  outFlags
	changes bool
	cursor  string
}

func (a *app) dutyCmd() *cobra.Command {
	var d dutyOptions
	cmd := &cobra.Command{
		Use: "duty [选择器...]", Aliases: []string{"值班"},
		Short:   "值班交接，优先查看核心风险、待复核问题和证据缺口",
		Long:    "只读最新台账。按运维优先级列出当前问题和缺少恢复证据的历史风险。--changes 对比前批，--decisions 回看巡检实际处置。",
		Example: "  swtele duty\n  swtele duty site=west --changes\n  swtele duty --priority P0 --detail\n  swtele duty --decisions --silenced",
		RunE:    func(cmd *cobra.Command, args []string) error { return d.run(cmd, a, args) },
	}
	f := cmd.Flags()
	d.output.command = cmd
	addFormats(cmd, &d.output.format, "text", "text", "json")
	f.IntVar(&d.output.limit, "limit", 10, "每页条数，0 显示全部")
	f.IntVar(&d.output.offset, "offset", 0, "跳过的条数，从 0 开始")
	f.StringVar(&d.cursor, "cursor", "", "与 --batch 一起使用，校验续页仍属于同一值班视图")
	f.BoolVar(&d.changes, "changes", false, "对比相邻台账，同时列出已确认恢复项")
	f.Bool("decisions", false, "回看本批巡检的原始决策，包含已静默项")
	f.BoolVar(&d.detail, "detail", false, "展开关联和低优先级问题，显示规则、标识和证据时间")
	f.String("priority", "", "精确筛选 P0 到 P4")
	f.String("port", "", "精确筛选接口")
	f.Bool("silenced", false, "仅查看静默命中")
	f.Bool("include-silenced", false, "同时显示静默项")
	f.StringSliceVar(&d.rules, "rule", nil, flagRule)
	f.StringSliceVar(&d.exclude, "exclude-rule", nil, flagExclude)
	f.StringVar(&d.severity, "severity", "", flagSev)
	f.StringVar(&d.category, "category", "", flagCategory)
	cmd.MarkFlagsMutuallyExclusive("changes", "decisions")
	cmd.MarkFlagsMutuallyExclusive("silenced", "include-silenced")
	return selectable(cmd)
}

func (d *dutyOptions) run(cmd *cobra.Command, a *app, args []string) error {
	pinned := a.batch
	if cmd.Flags().Changed("cursor") && (d.cursor == "" || pinned == "" || d.output.offset == 0) {
		return invalid("--cursor 需要同时指定 --batch 和非零 --offset")
	}
	// A first page without --batch included live maintenance state. Never
	// silently substitute an immutable historical replay for the next page.
	if strings.HasPrefix(d.cursor, "current-") {
		a.batch = ""
		defer func() { a.batch = pinned }()
	}
	if err := d.parse(cmd, a); err != nil {
		return err
	}
	s, err := a.session(cmd, args, !d.decisions)
	if err != nil {
		return err
	}
	if pinned != "" && pinned != s.v.Ledger.Batch {
		return staleDutyPage()
	}
	in, err := d.input(cmd, a, s, args)
	if err != nil {
		return err
	}
	doc := s.v.Duty(in)
	d.checkLinkCoverage(a, doc.Summary.InterfaceGaps, doc.Summary.AggregateGaps)
	if d.cursor != "" && doc.Cursor != d.cursor {
		return staleDutyPage()
	}
	start, end, page := d.output.page(len(doc.Items), false)
	doc.Page(s.v, start, end)
	if a.outputFormat(d.output.format) == "json" {
		for i := range doc.Items {
			item := &doc.Items[i]
			a.bindActionScope(cmd, s, item.Action.Arguments)
			// An exact-port query cannot carry arbitrary inventory selectors.
			if cmd.Flags().Changed("select") || cmd.Flags().Changed("exclude") {
				item.NextActions = nil
				continue
			}
			for _, step := range item.NextActions {
				a.bindActionScope(cmd, s, step.Arguments)
			}
		}
		return a.invocation.WriteResult(&doc, struct {
			Batch      string        `json:"batch"`
			Page       pageMetadata  `json:"page"`
			Assessment *ruleCoverage `json:"assessment,omitempty"`
		}{doc.Batch, page, d.assessment(a)})
	}
	if a.summary {
		status := doc.ResultStatus()
		gaps, _ := a.readErr.(*ledgerCoverageError) //nolint:errorlint // A joined operational failure must still be reported.
		if gaps != nil {
			a.readErr = nil
			status = "partial"
		}
		a.printDutySummary(cmd, doc, gaps)
		return reportedStatus(status)
	}
	d.print(cmd, a, doc, page)
	return nil
}

func (d *dutyOptions) assessment(a *app) *ruleCoverage {
	if a.freshness == nil || a.freshness.Assessment == nil {
		return nil
	}
	coverage := *a.freshness.Assessment
	if !d.detail {
		coverage.Reasons = nil
	}
	return &coverage
}

func staleDutyPage() error {
	return term.WithIssue(invalid("值班批次或可见问题已变化，请从首页重新查询"), term.Issue{Code: "revision_changed", Field: "cursor"})
}

func (d *dutyOptions) input(cmd *cobra.Command, a *app, s *session, args []string) (workflow.DutyInput, error) {
	var in workflow.DutyInput
	ctx := cmd.Context()
	sel, err := selectDevices(cmd, args)
	if err != nil {
		return in, err
	}
	in = workflow.DutyInput{
		Environment: s.r.EnvironmentName(), Mode: s.r.Config.Alerts.Mode, Devices: s.devs, Missing: len(s.missingDevices(sel)),
		Historical: a.batch != "", Changes: d.changes, IncludeMuted: d.all || d.decisions, OnlyMuted: d.muted,
		Expanded: d.detail || d.decisions || d.level != "" || d.port != "" || d.category != "" || len(d.rules)+len(d.exclude) > 0 || d.floor != assess.SeverityUnset,
		Matches:  func(x alert.Issue) bool { return x.Severity >= d.floor && d.matches(x) },
	}
	if d.decisions {
		log, err := s.savedDecisions(cmd)
		if err != nil {
			return in, err
		}
		in.Decisions = &log
		return in, nil
	}
	as, err := s.assess(ctx)
	if err != nil {
		return in, err
	}
	if err := a.assessmentCoverage(cmd, as, &d.riskFilters); err != nil {
		return in, err
	}
	in.Review, err = s.review(as)
	if err != nil {
		return in, err
	}
	if s.v.ComparisonBase() != nil {
		in.Previous, err = s.previousReview(ctx)
		if err != nil {
			return in, err
		}
	} else if d.changes {
		return in, term.WithIssue(fmt.Errorf("批次 %s 之前没有可比较批次", s.v.Ledger.Batch), term.Issue{Code: "comparison_unavailable", Field: "changes"})
	}
	preview, err := a.previewIssues(ctx, s, in.Review)
	if err != nil {
		return in, err
	}
	in.Snapshot, in.Records, in.Now = preview.snapshot, preview.rows, preview.now
	return in, nil
}

// The landing view uses the same ordering, exclusions and evidence as duty.
func (a *app) printDutySummary(cmd *cobra.Command, doc workflow.DutyReport, gaps *ledgerCoverageError) {
	w := a.out()
	s := doc.Summary
	fmt.Fprintf(w, "网络值班摘要　环境 %s　批次 %s\n", term.SingleLine(doc.Environment), term.SingleLine(doc.Batch))
	when := "未知"
	if !doc.LastObserved.IsZero() {
		age := a.env.Now().Sub(doc.LastObserved)
		label := since(age)
		if age < 0 {
			label = "观测时间晚于当前时间，请核对时钟"
		}
		when = doc.LastObserved.Format(time.RFC3339) + "（" + label + "）"
	}
	fmt.Fprintf(w, "最近有效观测 %s　本批观测 %d/%d 台　接口缺口 %d　聚合缺口 %d\n", when, s.Devices-s.Unobserved, s.Devices, s.InterfaceGaps, s.AggregateGaps)
	if gaps != nil {
		fmt.Fprintf(w, "证据不完整 %d/%d 台，以下仅列已观测的问题。\n", gaps.incomplete, gaps.total)
	}
	fmt.Fprintf(w, "优先处置 %d　待复核 %d　静默 %d\n", s.Urgent, s.Pending, s.Silenced)
	next := []string{"duty", "--detail"}
	if len(doc.Items) == 0 {
		fmt.Fprintln(w, "暂无优先处置项。缺少观测不能判定为正常。")
	} else {
		x := doc.Items[0]
		fmt.Fprintf(w, "优先查看 %s　%s\n", x.Priority, term.SingleLine(strings.TrimSpace(x.Device+" "+x.Mgmt+" "+x.Port)+"　"+x.Summary))
		if x.Mgmt != "" {
			next = []string{"diag", x.Mgmt, "--device"}
			if x.Port != "" {
				next = append(next, "--port", x.Port)
			}
		}
	}
	fmt.Fprintln(w, "下一步", a.diagnosticCommand(cmd, doc.Batch, next...))
}

func (d *dutyOptions) print(cmd *cobra.Command, a *app, doc workflow.DutyReport, page pageMetadata) {
	w := a.out()
	s := doc.Summary
	fmt.Fprintln(w, "网络值班摘要　批次", term.SingleLine(doc.Batch))
	if d.decisions {
		mode := "正式"
		if doc.Mode == "passive" {
			mode = "影子"
		}
		fmt.Fprintf(w, "%s决策　%s　实际投递需另行核实\n", mode, doc.DecidedAt.Format(time.RFC3339))
	} else if doc.View == "historical" {
		fmt.Fprintln(w, "历史台账按当前优先级评估，不套用今天的静默")
	} else if doc.Mode != "active" {
		fmt.Fprintln(w, "按优先级预览处置，巡检使用兼容通知")
	}
	fmt.Fprintf(w, "优先处置 %d　待复核 %d　静默 %d　合并 %d　关联 %d　低优先级 %d\n", s.Urgent, s.Pending, s.Silenced, s.Grouped, s.Inhibited, s.Deferred)
	if doc.Previous != "" || d.decisions {
		fmt.Fprintf(w, "新增 %d　升级 %d　持续 %d　恢复 %d　变化待验证 %d\n", s.New, s.Escalated, s.Ongoing, s.Resolved, s.Unverified)
	} else {
		fmt.Fprintln(w, "缺少可比前批，无法确认变化")
	}
	latest := "未知"
	if !doc.LastObserved.IsZero() {
		latest = doc.LastObserved.Format(time.RFC3339)
	}
	fmt.Fprintf(w, "本批观测 %d/%d 台　接口缺口 %d　聚合缺口 %d　最近有效观测 %s\n", s.Devices-s.Unobserved, s.Devices, s.InterfaceGaps, s.AggregateGaps, latest)
	for _, c := range doc.Candidates {
		fmt.Fprintf(w, "共同上游待核实 %s　%d 台设备同时出现 %s，尚未确认根因\n", term.SingleLine(c.Mgmt), c.Devices, term.SingleLine(c.Rule))
	}
	if len(doc.Items) == 0 {
		fmt.Fprintln(w, "本页没有匹配的问题。缺少观测不能判定为正常。")
	}
	for _, x := range doc.Items {
		d.printItem(cmd, a, doc.Batch, x)
	}
	if page.NextOffset > 0 {
		fmt.Fprintf(w, "另有 %d 项，沿用筛选条件并添加 --batch %s --cursor %s --offset %d 继续\n", page.Total-page.NextOffset, term.SingleLine(doc.Batch), doc.Cursor, page.NextOffset)
	}
}

func (d *dutyOptions) printItem(cmd *cobra.Command, a *app, batch string, x workflow.DutyItem) {
	w := a.out()

	state := transitionText[x.State]
	switch x.State {
	case workflow.Pending:
		state = "待复核"
	case workflow.Unverified:
		state = "变化待验证"
	}
	label := strings.TrimSpace(x.Mgmt + " " + x.Port + " " + x.Role)
	if x.Device != "" && x.Device != x.Mgmt {
		label = x.Device + " " + label
	}
	if x.Disposition == alert.Silenced {
		state += "（静默）"
	}
	if x.Count > 1 {
		label += fmt.Sprintf("（共 %d 项）", x.Count)
	}
	fmt.Fprintf(w, "\n%s %s　%s　%s\n", x.Priority, state, term.SingleLine(label), term.SingleLine(x.Summary))
	if x.State == workflow.Pending {
		fmt.Fprintln(w, "  缺少恢复证据，上次观测", x.ObservedAt.Format(time.RFC3339))
	}
	if x.Evidence != "" {
		label := "观测"
		if x.State == alert.Resolved {
			label = "原始观测"
		}
		fmt.Fprintln(w, "  "+label, term.SingleLine(x.Evidence))
	}
	if len(x.Reasons) > 0 {
		fmt.Fprintln(w, "  依据", term.SingleLine(strings.Join(x.Reasons, "、")+"。"+x.Risk))
	}
	if x.Impact != nil {
		fmt.Fprintln(w, "  范围", x.Impact.Summary)
	}
	if d.detail || d.decisions {
		fmt.Fprintln(w, "  ", term.SingleLine(x.Rule), severityText[x.Severity], decisionText[x.Disposition], x.ObservedAt.Format(time.RFC3339), term.SingleLine(x.Key))
	}
	if !a.quiet {
		args := []string{"diag", "--device", x.Mgmt}
		if x.Port != "" {
			args = append(args, "--port", x.Port)
		}
		fmt.Fprintln(w, "  →", a.diagnosticCommand(cmd, batch, args...))
	}
}
