package cli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/assess"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/alert"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/priority"
)

type triageOptions struct {
	riskFilters
	level                    priority.Level
	port                     string
	floor, threshold         assess.Severity
	explain, muted, all, dry bool
	decisions                bool
}

func addTriageFlags(cmd *cobra.Command) {
	fl := cmd.Flags()
	fl.Bool("triage", false, "按运维优先级查看值班首页，默认折叠低优先级、关联项和静默项")
	fl.Bool("decisions", false, "回查本批巡检的原始处置决策，包含跨批次确认的恢复（与 --triage 合用）")
	fl.Bool("explain", false, "解释运维优先级和影响范围（与 --triage 合用）")
	fl.Bool("silenced", false, "仅列出静默命中的问题（与 --triage 合用）")
	fl.Bool("include-silenced", false, "同时展开静默项（与 --triage 合用）")
	fl.String("priority", "", "精确筛选 P0 到 P4 的运维优先级（与 --triage 合用）")
	fl.String("port", "", "精确筛选接口（与 --triage 合用）")
	fl.Bool("dry-run", false, "预览 --triage --collect 的设备和维度，不连接设备")
	cmd.MarkFlagsMutuallyExclusive("silenced", "include-silenced")
}

func (a *app) runTriage(cmd *cobra.Command, args []string, f riskFilters, o outFlags) (bool, error) {
	fl := cmd.Flags()
	enabled, _ := fl.GetBool("triage")
	if !enabled {
		for _, name := range []string{"decisions", "explain", "silenced", "include-silenced", "priority", "port", "dry-run"} {
			if fl.Changed(name) {
				return false, invalid("--%s 需要 --triage", name)
			}
		}
		return false, nil
	}
	t := triageOptions{riskFilters: f}
	if err := t.parse(cmd, a); err != nil {
		return true, err
	}
	if sp := a.refresh[cmd]; sp.collect {
		if t.dry && a.outputFormat(o.format) != "table" && a.outputFormat(o.format) != "json" {
			return true, invalid("预览仅支持表格和 JSON")
		}
		if err := t.prepareCollection(cmd, a, args, sp); err != nil || t.dry {
			return true, err
		}
	}
	s, err := a.session(cmd, args, !t.decisions)
	if err != nil {
		return true, err
	}
	if t.decisions {
		return true, t.decisionsForBatch(cmd, a, s, &o)
	}
	return true, t.show(cmd, a, s, &o)
}

func (t *triageOptions) parse(cmd *cobra.Command, a *app) error {
	if err := t.validateRules(priority.LinkDown, priority.AggregateDown); err != nil {
		return err
	}
	fl := cmd.Flags()
	t.decisions, _ = fl.GetBool("decisions")
	t.explain, _ = fl.GetBool("explain")
	t.muted, _ = fl.GetBool("silenced")
	t.all, _ = fl.GetBool("include-silenced")
	t.dry, _ = fl.GetBool("dry-run")
	level, _ := fl.GetString("priority")
	t.level = priority.Level(strings.ToUpper(level))
	port, _ := fl.GetString("port")
	t.port = swtele.InterfaceKey(port)
	sp := a.refresh[cmd]
	switch {
	case fl.Changed("priority") && !t.level.Valid():
		return invalid("--priority 需要 P0、P1、P2、P3 或 P4")
	case fl.Changed("port") && (t.port == "" || strings.ContainsAny(port, "*?[]\r\n")):
		return invalid("--port 需要单个接口名")
	case t.decisions && (sp != nil && sp.collect || t.explain):
		return invalid("--decisions 只查看已有巡检记录，不能与 --collect、--explain 合用")
	case sp != nil && sp.live:
		return invalid("值班视图需要台账，补采请用 --collect")
	case (sp == nil || !sp.collect) && (t.dry || fl.Changed("max-age")):
		return invalid("--dry-run、--max-age 需要 --collect")
	case !t.decisions && (t.muted || t.all) && t.resolved:
		return invalid("已恢复问题不匹配当前静默，请去掉静默筛选")
	case !t.decisions && (t.muted || t.all) && a.batch != "":
		return invalid("历史批次不应用当前静默，请去掉静默筛选")
	}
	var err error
	if t.category != "" || t.port != "" {
		t.scopedRules, err = triageRules(t.category, t.port != "")
		if err != nil {
			return err
		}
	}
	if fl.Changed("severity") {
		t.floor, err = parseSeverity(t.severity)
		if err != nil {
			return err
		}
	}
	t.threshold, err = parseSeverity(a.failOn)
	return err
}

func (t *triageOptions) show(cmd *cobra.Command, a *app, s *session, o *outFlags) error {
	ctx := cmd.Context()
	assessments, err := s.assess(ctx)
	if err != nil {
		return err
	}
	if err := a.assessmentCoverage(cmd, assessments, &t.riskFilters); err != nil {
		return err
	}
	review, err := s.review(assessments)
	if err != nil {
		return err
	}
	var past *workflow.Review
	if s.v.ComparisonBase() != nil {
		past, err = s.previousReview(ctx)
		if err != nil {
			return err
		}
	}
	if (t.newOnly || t.resolved) && past == nil {
		return fmt.Errorf("批次 %s 之前没有可比较批次", s.v.Ledger.Batch)
	}
	preview, err := a.previewIssues(ctx, s, review)
	if err != nil {
		return err
	}
	records := preview.rows
	workflow.FoldDigestRepeats(records)
	doc := triageDocument{Mode: s.r.Config.Alerts.Mode, Batch: s.v.Ledger.Batch, Environment: s.r.EnvironmentName(), Historical: a.batch != "", Rows: []triageRow{}}
	if doc.Mode == "" {
		doc.Mode = "shadow"
	}
	if past != nil {
		doc.Previous = s.v.Prev.Batch
	}
	t.coverage(a, s, &doc)
	t.pendingReview(s, review, preview, &doc)
	if t.resolved {
		var uncertain int
		records, uncertain = review.Recoveries(past, t.matches)
		doc.Unverified += uncertain
		review = past
	}
	for _, r := range records {
		ranked := review.Ranked[review.Index[r.Key]]
		state := workflow.DutyState(past, r)
		if t.resolved {
			state = alert.Resolved
		}
		t.include(a, o, &doc, r, ranked.Rank, state)
	}
	return t.render(a, s, o, &doc)
}

func (t *triageOptions) coverage(a *app, s *session, doc *triageDocument) {
	round := s.v.Manifest.Round()
	doc.Devices = len(s.devs)
	for _, d := range s.devs {
		if round.HostGap(d.Identity.Mgmt.String()) != "" {
			doc.Unobserved++
		}
		if !round.Status(d, swtele.DimInterfaces).Complete() {
			doc.InterfaceGaps++
		}
		if !round.Status(d, swtele.DimAggregates).Complete() {
			doc.AggregateGaps++
		}
	}
	t.checkLinkCoverage(a, doc.InterfaceGaps, doc.AggregateGaps)
}
func (t *triageOptions) checkLinkCoverage(a *app, interfaceGaps, aggregateGaps int) {
	if !t.decisions && len(t.rules) > 0 && (t.ruleMatches(priority.LinkDown) && interfaceGaps > 0 ||
		t.ruleMatches(priority.AggregateDown) && (interfaceGaps+aggregateGaps) > 0) {
		a.readErr = errors.Join(a.readErr, errors.New("端口或聚合观测不足，无法完整评估所选规则"))
	}
}

const unverified = workflow.Unverified
