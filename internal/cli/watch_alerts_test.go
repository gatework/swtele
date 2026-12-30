package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/event"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/alert"
	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/internal/workflow"
)

func watchSession(t *testing.T, l riskLedger, now time.Time) (*app, *session, []workflow.DeviceAssessment) {
	t.Helper()
	a := &app{env: Env{Home: l.home, Now: func() time.Time { return now }, Stdout: io.Discard, Stderr: io.Discard}}
	r, err := a.load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	v, err := r.App.Open(t.Context(), "", true)
	if err != nil {
		t.Fatal(err)
	}
	s := &session{v: v, r: r, devs: v.Ledger.Devices()}
	result, err := s.assess(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return a, s, result
}

func watchRisk(t *testing.T) (riskLedger, time.Time) {
	t.Helper()
	l := newRiskLedger(t)
	at := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	for i, crc := range []uint64{50, 100, 150} {
		d := counterSwitch(at.Add(time.Duration(i)*time.Hour), crc)
		d.Identity.Name = "private-device"
		d.Interfaces.Get("GE1/0/1").Desc = "private-description"
		l.save(t, d)
	}
	return l, at.Add(2 * time.Hour)
}

func TestWatchActivePartialRouteRetry(t *testing.T) {
	t.Parallel()
	l, now := watchRisk(t)
	a, s, as := watchSession(t, l, now)
	ctx := t.Context()
	high := filter(as, assess.SeverityHigh, "")
	if len(high) != 1 {
		t.Fatalf("expected one alert: %+v", high)
	}
	legacy, note, err := a.watchAlerts(ctx, s, nil, as, high)
	if err != nil || len(legacy) != 1 || !strings.Contains(note, "影子评估提醒 1") {
		t.Fatalf("passive %v %q %v", legacy, note, err)
	}
	snapshot, err := s.r.Alerts.Snapshot(ctx)
	if err != nil || len(snapshot.Active) != 0 {
		t.Fatal("passive consumed live state", err)
	}
	failed := errors.New("route unavailable")
	var ids []string
	file := &event.Memory{}
	s.r.Config.Alerts.Mode = "active"
	s.r.Routes = []event.Route{
		{Name: "file", Sink: file},
		{Name: "webhook", Sink: event.SinkFunc(func(_ context.Context, events []event.Event) error {
			for _, e := range events {
				ids = append(ids, e.ID)
			}
			if len(ids) == 1 {
				return failed
			}
			return nil
		})},
	}
	legacy, _, err = a.watchAlerts(ctx, s, nil, as, high)
	if err == nil || len(legacy) != 0 || len(file.Events()) != 1 || len(ids) != 1 {
		t.Fatalf("partial delivery: sent=%d ids=%v err=%v", len(file.Events()), ids, err)
	}
	if err := a.deliverAlerts(ctx, s.r, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.watchAlerts(ctx, s, nil, as, high); err != nil {
		t.Fatal(err)
	}
	if len(file.Events()) != 1 || len(ids) != 2 || ids[0] != ids[1] || ids[0] != file.Events()[0].ID {
		t.Fatalf("successful route repeated or ID changed: %v, %+v", ids, file.Events())
	}
	raw, err := json.Marshal(file.Events())
	if err != nil || strings.Contains(string(raw), "private-") || !strings.Contains(string(raw), "technical_severity") {
		t.Fatalf("unsafe event %s %v", raw, err)
	}
}

func TestWatchSilenceEscalationAndAudit(t *testing.T) {
	t.Parallel()
	l, now := watchRisk(t)
	a, s, as := watchSession(t, l, now)
	ctx := t.Context()
	mute, err := s.r.Alerts.Add(ctx, alert.Silence{Device: "192.0.2.1", Port: "GE1/0/1", Rule: "counters.error_growth", Actor: "host-uid", Reason: "secret-note",
		CreatedAt: now, Start: now, End: now.Add(3 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"shadow", "legacy", "active"} {
		s.r.Config.Alerts.Mode = mode
		legacy, note, err := a.watchAlerts(ctx, s, nil, as, filter(as, assess.SeverityHigh, ""))
		if err != nil || len(legacy) != 0 || !strings.Contains(note, "静默 1") {
			t.Fatalf("%s: %v %q %v", mode, legacy, note, err)
		}
	}
	var item silenceEntry
	l.run(t, 0, &item, "silence", "show", mute.ID)
	if len(item.History) != 1 || item.Hits != 1 {
		t.Fatalf("duplicate hit or audit lost: %+v", item)
	}
	d := counterSwitch(now.Add(time.Hour), 200)
	d.Identity.Name = "private-device"
	l.save(t, d)
	a, s, as = watchSession(t, l, d.Observed)
	s.r.Config.Alerts.Mode = "active"
	sink := &event.Memory{}
	s.r.Routes = []event.Route{{Name: "file", Sink: sink}}
	for i := range as[0].Assessment.Findings {
		f := &as[0].Assessment.Findings[i]
		if f.Rule == "counters.error_growth" {
			f.Severity = assess.SeverityCritical
		}
	}
	_, _, err = a.watchAlerts(ctx, s, nil, as, filter(as, assess.SeverityHigh, ""))
	if err != nil || len(sink.Events()) != 1 {
		t.Fatalf("escalation disappeared %v %v", sink.Events(), err)
	}
	if v, _ := sink.Events()[0].Field("state"); v != alert.Escalated {
		t.Fatalf("state %s", v)
	}
}

func TestWatchActiveRequiresComparableRecovery(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	writeAssuranceSettings(t, l, map[string]string{"swtele.yml": "alerts: {mode: active}\n"})
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	sink := &event.Memory{}
	for i, state := range []swtele.State{swtele.StateUp, swtele.StateDown, swtele.StateDown, swtele.StateUp, swtele.StateUp} {
		d := triageSwitch(now.Add(time.Duration(i)*time.Minute), "192.0.2.1", "core", state)
		if i == 3 {
			d.Coverage = evidence.Coverage{}
		}
		l.save(t, d)
		a, s, as := watchSession(t, l, d.Observed)
		s.r.Config.Alerts = bootstrap.AlertSettings{Mode: "active"}
		s.r.Routes = []event.Route{{Name: "file", Sink: sink}}
		if _, _, err := a.watchAlerts(t.Context(), s, nil, as, nil); err != nil {
			t.Fatal(err)
		}
		if i == 3 {
			var doc triageDocument
			l.run(t, 0, &doc, "risk", "--triage", "--fail-on", "high")
			if len(doc.Pending) != 1 || doc.Total != 0 || doc.Pending[0].Mgmt != "192.0.2.1" {
				t.Fatalf("unobserved incident lost or treated as a new alarm: %+v", doc)
			}
		}
		if i == 2 {
			var doc triageDocument
			l.run(t, 0, &doc, "risk", "--triage", "--batch", s.v.Ledger.Batch, "--detail")
			if len(doc.Rows) != 1 || doc.Rows[0].State != alert.Ongoing {
				t.Fatalf("missing replay after aged-out adjacency: %+v", doc)
			}
		}
		want := []int{0, 1, 1, 1, 2}
		if len(sink.Events()) != want[i] {
			t.Fatalf("round %d: %v", i, sink.Events())
		}
	}
	if v, _ := sink.Events()[1].Field("state"); v != alert.Resolved {
		t.Fatalf("recovery %s", v)
	}
}

func TestWatchUnavailableRouteDoesNotBlockFollowingPages(t *testing.T) {
	t.Parallel()
	l, now := watchRisk(t)
	a, s, _ := watchSession(t, l, now)
	s.r.Config.Alerts.Mode = "active"
	sink := &event.Memory{}
	s.r.Routes = []event.Route{{Name: "healthy", Sink: sink}}
	round := alert.Round{Batch: "storm", At: now, Notify: true, Routes: []string{"removed", "healthy"}}
	for i := range 260 {
		round.Issues = append(round.Issues, alert.Issue{Key: event.Int(i), Rule: "test.alarm", Priority: "P1", Severity: assess.SeverityHigh, ObservedAt: now})
	}
	if _, err := s.r.Alerts.Apply(t.Context(), round); err != nil {
		t.Fatal(err)
	}
	if err := a.deliverAlerts(t.Context(), s.r, nil); err == nil || len(sink.Events()) != 260 {
		t.Fatalf("healthy route received %d, error %v", len(sink.Events()), err)
	}
}
