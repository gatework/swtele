package cli

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/alert"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/priority"
)

func TestDutyFollowsSamePortAndComparesOnlyFreshEvidence(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	at := time.Date(2026, 2, 1, 1, 0, 0, 0, time.UTC)
	save := func(n int, state swtele.State) string {
		when := at.Add(time.Duration(n) * time.Minute)
		return l.save(t, triageSwitch(when, "192.0.2.1", "access", state), triageSwitch(when, "192.0.2.2", "core", state))
	}
	first := save(0, swtele.StateUp)
	down := save(1, swtele.StateDown)
	var doc workflow.DutyReport
	l.run(t, 0, &doc, "duty", "--changes")
	if doc.Previous != first || doc.Summary.New != 2 || doc.Summary.Deferred != 1 || doc.Summary.Urgent != 1 || doc.Batch != down || len(doc.Items) != 1 {
		t.Fatalf("unusable handover: %+v", doc)
	}
	issue := doc.Items[0]
	if issue.Priority != priority.P1 || issue.Role != "core" || issue.Action.Operation != "swtele.diagnose" || issue.Action.Arguments["batch"] != down || issue.Action.Arguments["port"] != issue.Port || issue.Action.Arguments["target"] != "192.0.2.2" || issue.Action.Arguments["environment"] != nil {
		t.Fatal(issue)
	}
	out := diagnosticCLI(t, l.home, 0, "duty", "--select", "site=west")
	for _, word := range []string{"优先处置 1", "192.0.2.2", "swtele diag", "--batch " + down, "--port GE1/0/1", "--select site=west"} {
		if !strings.Contains(out, word) {
			t.Errorf("missing %q: %s", word, out)
		}
	}
	var detail workflow.DutyReport
	l.run(t, 0, &detail, "duty", "--detail", "--limit", "1")
	var second workflow.DutyReport
	l.run(t, 0, &second, "duty", "--detail", "--batch", down, "--offset", "1", "--limit", "1", "--cursor", detail.Cursor)
	if len(second.Items) != 1 || second.Items[0].Priority != priority.P3 || second.Cursor != detail.Cursor || second.View != "current" {
		t.Fatal(second)
	}
	save(2, swtele.StateUp)
	text := diagnosticCLI(t, l.home, ExitUsage, "duty", "--detail", "--batch", down, "--offset", "1", "--cursor", detail.Cursor, "--json")
	if !strings.Contains(text, "revision_changed") {
		t.Error(text)
	}
	var after workflow.DutyReport
	l.run(t, 0, &after, "duty", "--changes")
	if after.Summary.Resolved != 2 || after.Summary.Urgent != 0 || len(after.Items) != 2 || after.Items[0].State != alert.Resolved || after.Items[0].Impact != nil {
		t.Fatal(after)
	}
	for _, args := range [][]string{{"--changes", "--batch", first}, {"--cursor", "bad"}, {"--priority", "P5"}, {"--collect"}, {"--live"}, {"--silenced", "--batch", down}, {"--decisions", "--changes"}} {
		assuranceFailure(t, l, append([]string{"duty"}, args...)...)
	}
}

func TestDutyPendingSharesPaginationAndSurvivesGaps(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	start := time.Date(2026, 1, 6, 0, 0, 0, 0, time.UTC)
	var gap string
	for i := range 4 {
		now := start.Add(time.Duration(i) * time.Minute)
		coreState, otherState := swtele.StateUp, swtele.StateUp
		if i == 1 {
			coreState = swtele.StateDown
		}
		if i == 2 {
			otherState = swtele.StateDown
		}
		first := triageSwitch(now, "192.0.2.1", "core", coreState)
		second := triageSwitch(now, "192.0.2.2", "core", otherState)
		if i == 2 {
			first.Coverage = evidence.Coverage{}
		}
		batch := l.save(t, first, second)
		a, s, as := watchSession(t, l, now)
		if _, _, err := a.watchAlerts(t.Context(), s, nil, as, nil); err != nil {
			t.Fatal(err)
		}
		if i != 2 {
			continue
		}
		gap = batch
		var page workflow.DutyReport
		l.run(t, 1, &page, "duty", "--limit", "1")
		if page.Summary.Pending != 1 || page.Summary.Urgent != 1 || page.Summary.Visible != 2 || len(page.Items) != 1 || page.Items[0].Mgmt != "192.0.2.2" {
			t.Fatal(page)
		}
		var tail workflow.DutyReport
		l.run(t, 1, &tail, "duty", "--batch", gap, "--cursor", page.Cursor, "--offset", "1", "--limit", "1")
		if len(tail.Items) != 1 || tail.Items[0].State != workflow.Pending || tail.Items[0].Mgmt != "192.0.2.1" || tail.Items[0].Impact != nil {
			t.Fatal(tail)
		}
	}
	var historic workflow.DutyReport
	l.run(t, 0, &historic, "duty", "--batch", gap)
	if historic.View != "historical" || historic.Summary.Pending != 0 {
		t.Error(historic)
	}
	var decisions workflow.DutyReport
	l.run(t, 0, &decisions, "duty", "--decisions")
	if decisions.Mode != "passive" || decisions.Summary.Resolved != 2 || decisions.DecidedAt.IsZero() {
		t.Fatal(decisions)
	}
}

func TestDutyEmptyDecisionIsDistinctFromMissing(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	now := time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC)
	l.save(t, triageSwitch(now, "192.0.2.1", "core", swtele.StateUp))
	failed := diagnosticCLI(t, l.home, 1, "duty", "--decisions", "--json")
	if !strings.Contains(failed, "decisions_unavailable") {
		t.Fatal(failed)
	}
	a, s, as := watchSession(t, l, now)
	if _, _, err := a.watchAlerts(t.Context(), s, nil, as, nil); err != nil {
		t.Fatal(err)
	}
	var raw json.RawMessage
	l.run(t, 0, &raw, "duty", "--decisions")
	if !strings.Contains(string(raw), `"items":[]`) || strings.Contains(string(raw), "proof") {
		t.Fatal(string(raw))
	}
}

func TestDutyShowsCounterIncrementOnFirstPage(t *testing.T) {
	t.Parallel()
	l, batch := diagnosticLedger(t)
	var doc workflow.DutyReport
	l.run(t, 0, &doc, "duty", "--select", "site=east")
	if doc.Batch != batch || len(doc.Items) != 1 || !strings.Contains(doc.Items[0].Evidence, "CRC +31") {
		t.Fatalf("missing measured evidence: %+v", doc.Items)
	}
	if out := diagnosticCLI(t, l.home, 0, "duty", "--select", "site=east"); !strings.Contains(out, "CRC +31") {
		t.Fatal(out)
	}
}
