package cli

import (
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/event"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/alert"
)

func TestWatchHandoffPreservesPhysicalOutage(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	start := time.Date(2026, 1, 5, 12, 0, 0, 0, time.UTC)
	sink := new(event.Memory)
	save := func(i int, state swtele.State, mode string) string {
		t.Helper()
		now := start.Add(time.Duration(i) * time.Minute)
		batch := l.save(t, triageSwitch(now, "192.0.2.1", "core", state))
		a, s, as := watchSession(t, l, now)
		s.r.Config.Alerts.Mode = mode
		s.r.Routes = []event.Route{{Name: "file", Sink: sink}}
		if _, _, err := a.watchAlerts(t.Context(), s, nil, as, nil); err != nil {
			t.Fatal(err)
		}
		return batch
	}
	save(0, swtele.StateUp, "shadow")
	save(1, swtele.StateDown, "shadow")
	stillDown := save(2, swtele.StateDown, "shadow")
	writeAssuranceSettings(t, l, map[string]string{"swtele.yml": "alerts: {mode: active}\n"})
	for _, batch := range []string{"", stillDown} {
		var doc triageDocument
		args := []string{"risk", "--triage", "--rule", "link.down"}
		if batch != "" {
			args = append(args, "--batch", batch)
		}
		l.run(t, 0, &doc, args...)
		if len(doc.Rows) != 1 || doc.Rows[0].Priority != "P1" || doc.Rows[0].State != alert.Ongoing {
			t.Errorf("handoff hid a known DOWN port in %q: %+v", batch, doc)
		}
	}
	save(3, swtele.StateDown, "active")
	save(4, swtele.StateDown, "active")
	save(5, swtele.StateUp, "active")
	if got := sink.Events(); len(got) != 2 {
		t.Fatalf("expected a live notice and recovery, got %+v", got)
	} else {
		for i, want := range []string{alert.New, alert.Resolved} {
			if state, _ := got[i].Field("state"); state != want {
				t.Fatalf("event %d: %s", i, state)
			}
		}
	}
	save(6, swtele.StateDown, "active")
	if len(sink.Events()) != 3 {
		t.Fatal("missed independent recurrence")
	}
}

func TestWatchCompatibilityDropsDelayedMaintenanceSamples(t *testing.T) {
	t.Parallel()
	l, observed := watchRisk(t)
	a, s, as := watchSession(t, l, observed.Add(2*time.Minute))
	start := observed.Add(-time.Minute)
	_, err := s.r.Alerts.Add(t.Context(), alert.Silence{Device: "192.0.2.1", Port: "GE1/0/1", Rule: "counters.error_growth", Actor: "local", Reason: "ticket", CreatedAt: start, Start: start, End: observed.Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"shadow", "legacy"} {
		s.r.Config.Alerts.Mode = mode
		legacy, _, err := a.watchAlerts(t.Context(), s, nil, as, filter(as, assess.SeverityHigh, ""))
		if err != nil || len(legacy) > 0 {
			t.Errorf("delayed event leaked in %s: sent=%d err=%v", mode, len(legacy), err)
		}
	}
}

func TestTriagePendingCategoryAndRecordedDecision(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	start := time.Date(2026, 1, 6, 0, 0, 0, 0, time.UTC)
	var batch string
	for i, state := range []swtele.State{swtele.StateUp, swtele.StateDown, swtele.StateUp, swtele.StateUp} {
		now := start.Add(time.Duration(i) * time.Minute)
		d := triageSwitch(now, "192.0.2.1", "core", state)
		if i == 2 {
			d.Coverage = evidence.Coverage{}
		}
		batch = l.save(t, d)
		a, s, as := watchSession(t, l, now)
		if _, _, err := a.watchAlerts(t.Context(), s, nil, as, nil); err != nil {
			t.Fatal(err)
		}
		if i == 2 {
			for _, category := range []string{"runtime", "configuration"} {
				var doc triageDocument
				l.run(t, 0, &doc, "risk", "--triage", "--category", category)
				if (len(doc.Pending) == 1) != (category == "runtime") {
					t.Errorf("pending filter %s: %+v", category, doc)
				}
			}
		}
	}
	var doc triageDocument
	l.run(t, 0, &doc, "risk", "--triage", "--decisions", "--resolved", "--batch", batch)
	if len(doc.Rows) != 1 || doc.Rows[0].State != alert.Resolved || doc.Rows[0].Rule != "link.down" || doc.Rows[0].Priority != "P1" {
		t.Fatalf("watch recovery after a gap not available: %+v", doc)
	}
	text := diagnosticCLI(t, l.home, 0, "risk", "--triage", "--decisions", "--resolved", "--batch", batch)
	if !strings.Contains(text, "恢复") || !strings.Contains(text, "兼容") {
		t.Fatalf("ambiguous decision replay: %s", text)
	}
}
