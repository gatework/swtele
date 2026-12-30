package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/report"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/check"
	"github.com/gatework/swtele/internal/workflow"
)

// assess applies the same risk and lifecycle policies to a batch selection.
func (s *session) assess(ctx context.Context) ([]workflow.DeviceAssessment, error) {
	in := map[*swtele.Device]bool{}
	for _, d := range s.devs {
		in[d] = true
	}
	res, err := s.v.AssessWith(ctx, s.r.Policy, func(d *swtele.Device) bool { return in[d] }, workflow.AssessmentOptions{
		Lifecycle: s.r.Lifecycle, Logger: s.r.Logger,
	})
	if err != nil {
		return nil, fmt.Errorf("风险评估失败：%w", err)
	}
	return res, nil
}

var lifecycleText = workflow.LifecycleLabels()

// filter returns the findings at or above floor whose rule starts with
// rule, most severe first.
func filter(res []workflow.DeviceAssessment, floor assess.Severity, rule string) []assess.Finding {
	var out []assess.Finding
	for _, da := range res {
		for _, f := range da.Assessment.Findings {
			if f.Severity >= floor && strings.HasPrefix(string(f.Rule), rule) {
				out = append(out, f)
			}
		}
	}
	slices.SortStableFunc(out, func(a, b assess.Finding) int { return cmp.Compare(b.Severity, a.Severity) })
	return out
}

// riskFilters select findings.
type riskFilters struct {
	scopedRules        map[assess.RuleID]bool
	severity, category string
	rules, exclude     []string
	detail, newOnly    bool
	resolved           bool
}

func (f *riskFilters) add(cmd *cobra.Command, fixedRules bool) {
	fl := cmd.Flags()
	fl.StringVar(&f.severity, "severity", "medium", flagSev)
	fl.StringVar(&f.category, "category", "", flagCategory)
	if !fixedRules {
		fl.StringSliceVar(&f.rules, "rule", nil, flagRule)
	}
	fl.StringSliceVar(&f.exclude, "exclude-rule", nil, flagExclude)
	fl.BoolVar(&f.detail, "detail", fixedRules, flagRiskDetail)
	fl.BoolVar(&f.newOnly, "new", false, flagNew)
	fl.BoolVar(&f.resolved, "resolved", false, flagResolved)
	cmd.MarkFlagsMutuallyExclusive("new", "resolved")
}

func (f *riskFilters) ruleMatches(id assess.RuleID) bool {
	if f.scopedRules != nil && !f.scopedRules[id] {
		return false
	}
	matches := func(prefix string) bool { return strings.HasPrefix(string(id), prefix) }
	return (len(f.rules) == 0 || slices.ContainsFunc(f.rules, matches)) && !slices.ContainsFunc(f.exclude, matches)
}

func (f *riskFilters) validateRules(extra ...assess.RuleID) error {
	if len(f.rules)+len(f.exclude) == 0 {
		return nil
	}
	cat, err := check.Catalog()
	if err != nil {
		return err
	}
	ids := append(cat.IDs(), extra...)
	for status := range lifecycleText {
		ids = append(ids, assess.RuleID("lifecycle."+string(status)))
	}
	for _, prefix := range append(slices.Clone(f.rules), f.exclude...) {
		if !slices.ContainsFunc(ids, func(id assess.RuleID) bool { return strings.HasPrefix(string(id), prefix) }) {
			return invalid("未知规则前缀 %q", prefix)
		}
	}
	return nil
}

// Explain rules that could not assess the selected devices.
func (a *app) assessmentCoverage(cmd *cobra.Command, res []workflow.DeviceAssessment, f *riskFilters) error {
	cat, err := check.Catalog()
	if err != nil {
		return err
	}
	coverage := f.coverage(cat, res)
	if coverage.Devices == 0 {
		return nil
	}
	if a.freshness != nil {
		a.freshness.Assessment = &coverage
	}
	if slices.ContainsFunc(coverage.Reasons, func(r ruleReason) bool { return r.Reason == "previous_sample_required" }) {
		a.requirePreviousSample(true)
		if !a.quiet && !a.json {
			fmt.Fprintln(cmd.ErrOrStderr(), "缺少可比较的前一次计数器观测，暂不能判断增长。")
		}
	}
	if !a.quiet && !a.json && (cmd.Name() != "duty" || f.detail || coverage.Failed > 0 || len(f.rules) > 0) {
		fmt.Fprintf(cmd.ErrOrStderr(), "%d 台设备共 %d 项规则未能评估，失败 %d 项，跳过 %d 项", coverage.Devices, coverage.Failed+coverage.Skipped, coverage.Failed, coverage.Skipped)
		if len(coverage.Missing) > 0 {
			fmt.Fprintf(cmd.ErrOrStderr(), "，缺少完整观测：%s", strings.Join(coverage.Missing, "、"))
		}
		fmt.Fprintln(cmd.ErrOrStderr())
		for _, r := range coverage.Reasons {
			if r.State == assess.RuleFailed || len(f.rules) > 0 {
				fmt.Fprintf(cmd.ErrOrStderr(), "  %s %s × %d\n", r.Rule, r.Reason, r.Count)
			}
		}
	}
	// A catalog-wide inspection includes rules not applicable to every platform.
	// An explicitly requested rule, by contrast, must be evaluated.
	if coverage.Failed > 0 || cmd.Flags().Changed("rule") {
		a.readErr = errors.Join(a.readErr, errors.New("所选风险规则未完成评估"))
	}
	return nil
}

func (f *riskFilters) coverage(cat *assess.Catalog[*check.Target], res []workflow.DeviceAssessment) ruleCoverage {
	missing := map[string]bool{}
	var coverage ruleCoverage
	type key struct {
		rule   assess.RuleID
		state  assess.RuleState
		reason assess.Reason
	}
	counts := map[key]int{}
	for _, da := range res {
		affected := false
		for _, o := range da.Assessment.Rules {
			if len(f.rules) > 0 && o.State == assess.RuleRan && counterRule(o.Rule) && da.Elapsed() == 0 {
				o.State, o.Reason = assess.RuleSkipped, "previous_sample_required"
			}
			if !f.missingRule(cat, da.Target, o) {
				continue
			}
			affected = true
			counts[key{o.Rule, o.State, o.Reason}]++
			if o.State == assess.RuleFailed {
				coverage.Failed++
			} else {
				coverage.Skipped++
			}
			for _, dim := range o.Missing {
				if dim == check.DimRoutingPeers {
					missing[string(swtele.DimBGP)], missing[string(swtele.DimOSPF)] = true, true
					continue
				}
				missing[string(dim)] = true
			}
		}
		if affected {
			coverage.Devices++
		}
	}
	coverage.Missing = slices.Sorted(maps.Keys(missing))
	for k, n := range counts {
		coverage.Reasons = append(coverage.Reasons, ruleReason{Rule: k.rule, State: k.state, Reason: k.reason, Count: n})
	}
	slices.SortFunc(coverage.Reasons, func(x, y ruleReason) int {
		return cmp.Or(cmp.Compare(x.Rule, y.Rule), cmp.Compare(x.State, y.State), cmp.Compare(x.Reason, y.Reason))
	})
	return coverage
}

func (f *riskFilters) missingRule(cat *assess.Catalog[*check.Target], t *check.Target, o assess.RuleOutcome) bool {
	if !f.ruleMatches(o.Rule) || o.State != assess.RuleSkipped && o.State != assess.RuleFailed {
		return false
	}
	r, ok := cat.Lookup(o.Rule)
	if !ok || f.category != "" && string(r.Meta().Category) != f.category {
		return false
	}
	if o.State == assess.RuleSkipped && strings.HasPrefix(string(o.Rule), "stack.mad_") {
		d := t.Device
		observed := d.Coverage.Complete(swtele.DimStack)
		if t.Observed != nil {
			observed = t.Observed(d, swtele.DimStack)
		}
		if observed && (d.Stack == nil || d.Stack.Kind != swtele.StackIRF || len(d.Stack.Members) == 1) {
			return false
		}
	}
	return true
}

type ruleReason struct {
	Rule   assess.RuleID    `json:"rule"`
	State  assess.RuleState `json:"state"`
	Reason assess.Reason    `json:"reason"`
	Count  int              `json:"count"`
}

type ruleCoverage struct {
	Failed  int          `json:"failed"`
	Reasons []ruleReason `json:"reasons"`
	Devices int          `json:"devices"`
	Skipped int          `json:"skipped"`
	Missing []string     `json:"missing_dimensions,omitempty"`
}

// select applies the filters; with --new or --resolved it compares with
// the findings of the previous batch.
func (a *app) selectFindings(cmd *cobra.Command, s *session, f *riskFilters) ([]assess.Finding, error) {
	floor, err := parseSeverity(f.severity)
	if err != nil {
		return nil, err
	}
	keep := func(x assess.Finding) bool {
		if x.Severity < floor || f.category != "" && string(x.Category) != f.category {
			return false
		}
		return f.ruleMatches(x.Rule)
	}
	res, err := s.assess(cmd.Context())
	if err != nil {
		return nil, err
	}
	if err := a.assessmentCoverage(cmd, res, f); err != nil {
		return nil, err
	}
	if !f.newOnly && !f.resolved {
		return slices.DeleteFunc(filter(res, floor, ""), func(x assess.Finding) bool { return !keep(x) }), nil
	}
	if s.v.Prev == nil {
		return nil, fmt.Errorf("批次 %s 之前没有批次，无法比较新增或消失的发现", s.v.Ledger.Batch)
	}
	prev, err := s.r.App.PreviousView(cmd.Context(), s.v)
	if err != nil {
		return nil, err
	}
	selected := make(map[string]bool, len(s.devs))
	for _, d := range s.devs {
		selected[d.Identity.Mgmt.String()] = true
	}
	past := &session{r: s.r, v: prev}
	for _, d := range prev.Ledger.Devices() {
		if !s.selected || selected[d.Identity.Mgmt.String()] {
			past.devs = append(past.devs, d)
		}
	}
	if sp := a.refresh[cmd]; cmd.Flags().Changed("exclude") || sp != nil && (sp.collect || s.runtime) {
		past.v = prev.ForDevices(past.devs, nil)
	}
	was, err := past.assess(cmd.Context())
	if err != nil {
		return nil, err
	}
	current, reference := s.v, prev
	if f.resolved {
		res, was = was, res
		current, reference = reference, current
	}
	catalog, err := check.Catalog()
	if err != nil {
		return nil, err
	}
	requires := map[assess.RuleID][]evidence.Dimension{}
	for rule := range catalog.Rules() {
		m := rule.Meta()
		requires[m.ID] = m.Requires
	}
	fs, gaps := changedFindings(res, assessmentOf(current, res), assessmentOf(reference, was), keep, requires, f.resolved)
	if len(gaps) > 0 {
		if a.freshness == nil {
			a.freshness = ledgerFreshness(s, s.devs, a.refresh[cmd])
		}
		a.freshness.Gaps = gaps
		a.readErr = errors.Join(a.readErr, errors.New("部分风险缺少可比较的观测"))
	}
	return fs, nil
}

func (a *app) riskCmd() *cobra.Command {
	cmd := a.findingsCmd("risk [选择器...]", "风险", shortRisk, nil,
		"  swtele risk                           # 按规则汇总中级以上风险\n"+
			"  swtele risk --detail --severity high  # 高危明细\n"+
			"  swtele risk role=core --new           # 较上一批次新增的风险\n"+
			"  swtele risk --rule optics. --rule counters.\n"+
			"  swtele risk --triage --explain        # 按角色和冗余状况排序")
	addTriageFlags(cmd)
	return cmd
}

// findingsCmd is a findings report; fixed restricts it to rule families.
func (a *app) findingsCmd(use, alias, short string, fixed []string, example string) *cobra.Command {
	var f riskFilters
	var o outFlags
	cmd := &cobra.Command{
		Use: use, Aliases: []string{alias}, Short: short, Example: example,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(fixed) == 0 {
				if ok, err := a.runTriage(cmd, args, f, o); ok || err != nil {
					return err
				}
			}
			if len(fixed) > 0 {
				f.rules = fixed
			}
			if err := f.validateRules(); err != nil {
				return err
			}
			floor, err := parseSeverity(f.severity)
			if err != nil {
				return err
			}
			threshold, err := parseSeverity(a.failOn)
			if err != nil {
				return err
			}
			s, err := a.session(cmd, args, true)
			if err != nil {
				return err
			}
			all := f
			if threshold != assess.SeverityUnset && threshold < floor {
				all.severity = a.failOn
			}
			fs, err := a.selectFindings(cmd, s, &all)
			if err != nil {
				return err
			}
			a.thresholdHit = threshold != assess.SeverityUnset && slices.ContainsFunc(fs, func(x assess.Finding) bool { return x.Severity >= threshold })
			fs = slices.DeleteFunc(fs, func(x assess.Finding) bool { return x.Severity < floor })
			return a.printFilteredFindings(cmd, s, &o, &f, fs)

		},
	}
	cmd.Flags().StringVar(&a.failOn, "fail-on", "", "存在达到该严重级的发现时返回 3")
	f.add(cmd, len(fixed) > 0)
	o.add(cmd, 200)
	return cmd
}

func (a *app) printFilteredFindings(cmd *cobra.Command, s *session, o *outFlags, f *riskFilters, fs []assess.Finding) error {
	if !a.json && a.freshness != nil {
		for _, g := range a.freshness.Gaps {
			fmt.Fprintf(a.out(), "不可比较　%s　%s　%s　%s　%s\n", g.Batch, g.Subject, g.Lane, g.Rule, gapText(g.Reason))
		}
	}
	err := a.emitFindings(o, fs, f.detail || len(f.rules) > 0 && !cmd.Flags().Changed("detail"), s.dataNote())
	if f.resolved {
		return a.followUp(cmd, s, err, append([]string{"risk", "--triage", "--resolved"}, cmd.Flags().Args()...)...)
	}
	return a.followUp(cmd, s, err)
}

func (a *app) emitFindings(o *outFlags, fs []assess.Finding, detail bool, note string) error {
	if detail {
		t := &report.Table{Columns: []string{"级别", "设备", "对象", "问题", "说明", "规则"}}
		for _, x := range fs {
			dev := x.Subject.Parts()[0].Key
			t.Add(severityText[x.Severity], dev, subjectText(x.Subject, true), x.Title, x.Detail, string(x.Rule))
		}
		return emitRows(a, o, "风险明细", t, fs, fmt.Sprintf("共 %d 条发现", len(fs)), note)
	}
	table, groups := groupFindings(fs)
	return emitSummaries(a, o, "风险汇总", table, groups, fmt.Sprintf("共 %d 条发现；--detail 查看明细，--rule 规则前缀 限定范围", len(fs)), note)
}

// ruleSummary groups findings by rule: title, worst severity, count and
// devices concerned.
func ruleSummary(fs []assess.Finding) *report.Table {
	t, _ := groupFindings(fs)
	return t
}

type findingGroup struct {
	Rule     assess.RuleID   `json:"rule"`
	Severity assess.Severity `json:"severity"`
	Title    string          `json:"title"`
	Count    int             `json:"count"`
	Devices  int             `json:"devices"`
}

func groupFindings(fs []assess.Finding) (*report.Table, []findingGroup) {
	type key struct {
		rule assess.RuleID
		sev  assess.Severity
	}
	type agg struct {
		title   string
		n       int
		devices map[string]bool
	}
	by := map[key]*agg{}
	for _, x := range fs {
		k := key{x.Rule, x.Severity}
		g := by[k]
		if g == nil {
			g = &agg{title: x.Title, devices: map[string]bool{}}
			by[k] = g
		}
		g.n++
		g.devices[cmp.Or(findingField(x, "mgmt"), x.Subject.Parts()[0].Key)] = true
	}
	keys := slices.SortedFunc(maps.Keys(by), func(x, y key) int {
		return cmp.Or(cmp.Compare(y.sev, x.sev), cmp.Compare(by[y].n, by[x].n), strings.Compare(string(x.rule), string(y.rule)))
	})
	t := &report.Table{Columns: []string{"级别", "问题", "数量", "涉及设备", "规则"}}
	var groups []findingGroup
	for _, k := range keys {
		g := by[k]
		groups = append(groups, findingGroup{k.rule, k.sev, g.title, g.n, len(g.devices)})
		t.Add(severityText[k.sev], g.title, strconv.Itoa(g.n), strconv.Itoa(len(g.devices)), string(k.rule))
	}
	return t, groups
}

// printRisks prints the health score and the findings of d in the
// device view; hints (info) are left out.
func (a *app) printRisks(cmd *cobra.Command, s *session, d *swtele.Device) error {
	res, err := (&session{v: s.v, r: s.r, devs: []*swtele.Device{d}}).assess(cmd.Context())
	if err != nil || len(res) == 0 {
		return err
	}
	as := res[0].Assessment
	fs := slices.DeleteFunc(slices.Clone(as.Findings), func(f assess.Finding) bool { return f.Severity < assess.SeverityLow })
	fmt.Fprintf(a.out(), "  健康分：%s，已发现风险 %d 条\n", scoreText(assessmentScore(as)), len(fs))
	for n, f := range fs {
		if n == 8 {
			fmt.Fprintf(a.out(), "    ……另有 %d 条，见 swtele risk %s --detail\n", len(fs)-8, d.Identity.Mgmt)
			break
		}
		fmt.Fprintf(a.out(), "    [%s] %s：%s\n", severityText[f.Severity], subjectText(f.Subject, true), cmp.Or(f.Detail, f.Title))
	}
	return nil
}

// printPortRisks prints the findings about one port.
func (a *app) printPortRisks(cmd *cobra.Command, s *session, d *swtele.Device, i *swtele.Interface) error {
	res, err := (&session{v: s.v, r: s.r, devs: []*swtele.Device{d}}).assess(cmd.Context())
	if err != nil || len(res) == 0 {
		return err
	}
	k := i.Key()
	for _, f := range res[0].Assessment.Findings {
		for _, p := range f.Subject.Parts() {
			if p.Kind == "interface" && swtele.InterfaceKey(p.Key) == k && f.Severity >= assess.SeverityLow {
				fmt.Fprintf(a.out(), "风险：[%s] %s\n", severityText[f.Severity], cmp.Or(f.Detail, f.Title))
			}
		}
	}
	return nil
}
