package cli

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/gatework/swtele/alert"
)

func TestTriageDecisionsSurviveCancellationAndModeChange(t *testing.T) {
	t.Parallel()
	l, now := watchRisk(t)
	a, s, as := watchSession(t, l, now)
	ctx := t.Context()
	batch := s.v.Ledger.Batch
	for _, flags := range [][]string{
		{"--decisions"},
		{"--triage", "--decisions", "--batch", batch},
		{"--triage", "--decisions", "--explain"},
		{"--triage", "--decisions", "--collect", "--dry-run", "192.0.2.1"},
	} {
		assuranceFailure(t, l, append([]string{"risk"}, flags...)...)
	}
	mute, err := s.r.Alerts.Add(ctx, alert.Silence{Device: "192.0.2.1", Port: "GE1/0/1", Rule: "counters.error_growth", Actor: "private-user", Reason: "private-reason", CreatedAt: now, Start: now, End: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.watchAlerts(ctx, s, nil, as, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.r.Alerts.Cancel(ctx, mute.ID, "private-operator", "private-cancel", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	writeAssuranceSettings(t, l, map[string]string{"swtele.yml": "alerts: {mode: active}\n"})
	args := []string{"risk", "--triage", "--decisions", "--silenced", "--batch", batch, "--detail"}
	var raw json.RawMessage
	l.run(t, 0, &raw, args...)
	for _, private := range []string{"private-user", "private-reason", "private-cancel", "private-operator", "private-description", "generation", "proof"} {
		if bytes.Contains(raw, []byte(private)) {
			t.Fatalf("private %s disclosed", private)
		}
	}
	var doc triageDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if !doc.Historical || !doc.DecidedAt.Equal(now) || doc.Mode != "passive" || doc.Silenced != 1 || len(doc.Rows) != 1 || doc.Rows[0].Disposition != alert.Silenced || doc.Rows[0].SilenceID != mute.ID {
		t.Fatalf("changed original decision: %+v", doc)
	}
	var current triageDocument
	l.run(t, 0, &current, "risk", "--triage", "--batch", batch, "--detail")
	if len(current.Rows) == 0 || current.Silenced != 0 || !current.DecidedAt.IsZero() {
		t.Fatalf("today's settings leaked into history: %+v", current)
	}
	if hits, err := s.r.Alerts.Hits(ctx, mute.ID); err != nil || len(hits) != 1 {
		t.Fatalf("read changed audit: %v %v", hits, err)
	}
}
