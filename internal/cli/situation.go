package cli

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/internal/workflow"
)

func (a *app) situationCmd() *cobra.Command {
	var o fleetPage
	var compare, section string
	sections := []string{"all", "findings", "observations", "sites"}
	cmd := &cobra.Command{Use: "situation", Short: "值班全网态势，定位恶化站点、核心链路、潜在影响和覆盖盲区", Args: cobra.NoArgs,
		Long:    "只读最近两轮同范围常规运行态巡检。后续补采单列，连续至少三轮的劣化仅列为观察。指定 --batch 与 --compare 可复核两批台账。",
		Example: "  swtele situation\n  swtele situation --section observations --json",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := o.validate(); err != nil {
				return err
			}
			if !slices.Contains(sections, section) {
				return invalid("请选择 all、findings、observations 或 sites")
			}
			if cmd.Flags().Changed("batch") || cmd.Flags().Changed("compare") {
				if !bootstrap.ValidEvidenceID(a.batch) || !bootstrap.ValidEvidenceID(compare) || compare >= a.batch {
					return invalid("请同时指定 --batch 和更早的 --compare")
				}
			}
			ctx := cmd.Context()
			r, err := a.openResources(ctx, bootstrap.Settings{Query: true, ReadOnly: true, Pinned: true, Offline: true, ExistingInventory: true, NativeOnly: true})
			if err != nil {
				return err
			}
			w := a.evidenceWindow(r)
			rounds, err := r.Situation(ctx, compare, a.batch, w.Now)
			if err != nil {
				return friendly(err)
			}
			in, err := a.situationInput(ctx, r, rounds)
			if err != nil {
				return err
			}
			in.Window, in.SiteKey, in.Section = w, o.site, section
			v := rounds.After.View
			doc, err := v.Situation(ctx, in)
			if err != nil {
				return err
			}
			doc.Cursor, err = telemetryCursor(o.cursor, o.offset, o.limit, doc)
			if err != nil {
				return err
			}
			start, end, page := o.page(doc.Total, false)
			doc.Page(v, start, end)
			a.bindFleetActions(r, doc.NextActions)
			for _, i := range doc.Items {
				a.bindFleetActions(r, i.NextActions)
			}
			if a.outputFormat(o.format) == "json" {
				return a.invocation.WriteResult(&doc, map[string]any{"batch": doc.Batch, "comparison_batch": doc.Compare, "page": page})
			}
			a.printSituation(doc, page)
			return nil
		}}
	o.flags(cmd)
	f := cmd.Flags()
	f.StringVar(&compare, "compare", "", "显式复核较早批次，须同时指定 --batch")
	f.StringVar(&section, "section", "all", "全部、仅问题、仅观察或按站点翻页")
	ncli.SetChoices(f.Lookup("section"), sections...)
	return cmd
}

func (a *app) situationInput(ctx context.Context, r *bootstrap.Resources, rounds bootstrap.SituationRounds) (workflow.SituationInput, error) {
	sel := rounds.Selection
	q := sel.Query
	in := workflow.SituationInput{Source: "unverified", Compare: q.Before, History: rounds.History, Recent: rounds.Recent, Gaps: sel.Gaps, Changes: map[string]string{}}
	if q.Scheduled || len(sel.Rounds) > 0 {
		in.Source = "runtime"
	} else if q.After != "" {
		in.Source = "explicit"
	}
	if rounds.After.View == nil {
		return in, nil
	}
	left, right := frozenSide(rounds.Before), frozenSide(rounds.After)
	changes := map[findingID]string{}
	p, err := comparePatrol(ctx, q, rounds.Before, rounds.After, left, right, changes)
	if err != nil {
		return in, err
	}
	gaps, trend := situationGaps(p, rounds.Before.View != nil && rounds.Before.View.Manifest.Previous == "" && left.previous == "")
	in.Gaps = append(in.Gaps, gaps...)
	in.TrendGaps = trend
	in.Comparable = p.Comparable && len(left.gaps) == 0 && len(right.gaps) == 0
	view := rounds.After.View
	if in.Comparable {
		view = view.WithPrevious(rounds.Before.View)
		in.Before = rounds.Before.View
	}
	current := &session{r: r, v: view}
	in.Current, err = current.review(right.results())
	if err != nil {
		return in, err
	}
	if rounds.Before.View != nil {
		prior := &session{r: r, v: rounds.Before.View}
		in.Past, err = prior.review(left.results())
		if err != nil {
			return in, err
		}
		if err := prior.replayLinks(ctx, in.Past); err != nil {
			return in, err
		}
		if in.Comparable {
			in.Current.ContinueLinks(in.Past)
		}
	}
	preview, err := a.previewIssues(ctx, current, in.Current)
	if err != nil {
		return in, err
	}
	in.Decisions = preview.rows
	for _, review := range []*workflow.Review{in.Current, in.Past} {
		if review == nil {
			continue
		}
		for _, x := range review.Ranked {
			in.Changes[x.Issue.Key] = changes[findingKey(x.Finding)]
		}
	}
	return in, nil
}

func (s *patrolSide) results() []workflow.DeviceAssessment {
	out := make([]workflow.DeviceAssessment, 0, len(s.devices))
	for _, host := range slices.Sorted(maps.Keys(s.devices)) {
		out = append(out, s.devices[host].assessment)
	}
	return out
}

func (a *app) printSituation(r workflow.SituationReport, page pageMetadata) {
	w := a.out()
	c := r.Summary
	fmt.Fprintf(w, "全网态势　%s → %s　巡检目标 %d 台　有发现 %d 台　盲区 %d 台\n", dash(r.Compare), dash(r.Batch), c.Targets, c.Affected, c.Blind)
	if r.Source == "unverified" {
		fmt.Fprintln(w, "未核实常规巡检范围，以下仅表示可用台账内的设备。")
	}
	if !r.Comparable {
		fmt.Fprintln(w, "两轮证据不可比，暂不能确认新增、升级或恢复。")
	}
	fmt.Fprintf(w, "紧急 %d　新增 %d　升级 %d　持续 %d　恢复 %d　待核实 %d　静默 %d　折叠 %d　观察 %d\n", c.Urgent, c.New, c.Worse, c.Persistent, c.Resolved, c.Unverified, c.Silenced, c.Folded, c.Watching)
	if len(r.Gaps) > 0 {
		fmt.Fprintln(w, "证据缺口", strings.Join(r.Gaps, "、"))
	}
	for _, s := range r.Sites {
		fmt.Fprintf(w, "站点 %s　紧急 %d　新增或升级 %d　盲区 %d/%d　观察 %d\n", s.SiteKey, s.Urgent, s.New+s.Worse, s.Blind, s.Targets, s.Watching)
	}
	if r.SiteCount > len(r.Sites) && r.Section != "sites" {
		fmt.Fprintf(w, "共 %d 个站点，用 --section sites 分页查看。\n", r.SiteCount)
	}
	if slices.Contains(r.TrendGaps, "missing_baseline") {
		fmt.Fprintln(w, "对比起点缺少更早的计数器样本，不能判断此前增长趋势。")
	}
	if r.TrendStatus == "insufficient_rounds" {
		fmt.Fprintln(w, "连续常规巡检不足三轮，无法判断持续劣化。")
	}
	changes := map[string]string{"new": "新增", "worse": "升级", "improved": "改善", "persistent": "持续", "resolved": "恢复", "incomparable": "待核实", "rising": "连续增长", "falling": "连续下降"}
	for _, i := range r.Items {
		if i.Change == "observation" {
			fmt.Fprintf(w, "仅观察　%s %s %s　%s %s　连续 %d 轮\n", i.Role, i.DeviceKey, i.Port, i.Metric, changes[i.Direction], i.Rounds)
			continue
		}
		fmt.Fprintf(w, "%s　%s　%s %s %s　%s", i.Priority, changes[i.Change], i.Role, i.DeviceKey, i.Port, i.Rule)
		if i.Impact != nil {
			fmt.Fprintf(w, "　潜在下游 %d 台，证据缺口 %d 项", i.Impact.Devices, len(i.Impact.Gaps))
		}
		fmt.Fprintln(w)
		fmt.Fprintf(w, "  站点 %s\n", i.SiteKey)
		if i.Change == "resolved" && i.Verification != nil {
			v := i.Verification
			status := map[string]string{"interface_up": "接口已恢复 UP", "aggregate_available": "聚合已有可用成员", "rule_cleared": "同一检查已通过"}[v.Basis]
			fmt.Fprintf(w, "  %s　观测 %s → %s，业务恢复仍需单独核实。\n", status, v.PreviousAt.Format(time.RFC3339), i.ObservedAt.Format(time.RFC3339))
			if len(v.Dimensions) > 0 {
				fmt.Fprintf(w, "  复核证据　swtele telemetry coverage --batch %s --device-key %s --dimension %s\n", r.Batch, i.DeviceKey, v.Dimensions[0])
			}
		}
	}
	for _, e := range r.Recent {
		fmt.Fprintf(w, "后续证据 %s　新增观测 %d/%d 台，未替换常规巡检\n", e.Batch, e.FreshDevices, e.Targets)
	}
	if c.Blind > 0 {
		fmt.Fprintf(w, "用 swtele telemetry coverage --batch %s 复核覆盖盲区。\n", r.Batch)
	}
	a.printContinuation(page, r.Cursor)
}
