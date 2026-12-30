package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/term"
	"github.com/gatework/swtele/alert"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/priority"
)

// Project stored verdicts only. Re-running today's policy or applying today's
// silences here would change the historical decision the user is auditing.
func (t *triageOptions) decisionsForBatch(cmd *cobra.Command, a *app, s *session, o *outFlags) error {
	log, err := s.savedDecisions(cmd)
	if err != nil {
		return err
	}
	batch := s.v.Ledger.Batch
	doc := triageDocument{Mode: "active", Batch: batch, Environment: s.r.EnvironmentName(), Historical: true, DecidedAt: log.At, Rows: []triageRow{}}
	if log.Passive {
		doc.Mode = "passive"
	}
	t.coverage(a, s, &doc)
	for _, r := range workflow.SelectedDecisions(log.Records, s.devs) {
		if t.resolved && r.State != alert.Resolved {
			continue
		}
		t.include(a, o, &doc, r, priority.Result{}, r.State)
	}
	return t.render(a, s, o, &doc)
}

func (s *session) savedDecisions(cmd *cobra.Command) (alert.Decisions, error) {
	batch := s.v.Ledger.Batch
	if batch == "" || s.r.Alerts == nil {
		return alert.Decisions{}, invalid("巡检决策需要已发布的台账批次")
	}
	log, err := s.r.Alerts.Decisions(cmd.Context(), batch)
	if err != nil {
		return alert.Decisions{}, fmt.Errorf("读取巡检决策：%w", err)
	}
	if log.At.IsZero() {
		return alert.Decisions{}, term.WithIssue(fmt.Errorf("批次 %s 没有巡检决策记录。去掉 --decisions 可查看台账评估", batch), term.Issue{Code: "decisions_unavailable", Field: "decisions"})
	}
	return log, nil
}
