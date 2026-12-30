package cli

import (
	"strings"
	"testing"

	"github.com/gatework/swtele/alert"
	"github.com/gatework/swtele/priority"
)

func TestDutyPageOrdersPendingWithoutBuryingEmergencies(t *testing.T) {
	t.Parallel()
	rows := []triageRow{
		{Priority: priority.P0, State: alert.New, Mgmt: "192.0.2.1", Summary: "聚合中断"},
		{Priority: priority.P2, State: alert.Ongoing, Mgmt: "192.0.2.2", Summary: "普通风险"},
	}
	var pending []pendingIssue
	for _, mgmt := range []string{"192.0.2.10", "192.0.2.11", "192.0.2.12", "192.0.2.13"} {
		pending = append(pending, pendingIssue{Priority: priority.P1, Rule: "link.down", Mgmt: mgmt})
	}
	for _, detail := range []bool{false, true} {
		var out strings.Builder
		a := app{env: Env{Stdout: &out}}
		a.printDutyPage(rows, pending, detail)
		page := out.String()
		first, second, third := strings.Index(page, "聚合中断"), strings.Index(page, "待复核"), strings.Index(page, "普通风险")
		if first < 0 || first >= second || second >= third || strings.Contains(page, "192.0.2.13") != detail || strings.Count(page, "待复核") != 1 {
			t.Fatalf("detail=%t: %s", detail, page)
		}
	}
}
