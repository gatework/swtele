package alert_test

import (
	"errors"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"

	"github.com/gatework/swtele/alert"
	"github.com/gatework/swtele/priority"
)

func incident(key string, level priority.Level, at time.Time) alert.Issue {
	return alert.Issue{
		Key: key, Device: "core", Generation: "core-1", Mgmt: "192.0.2.1",
		Site: "lab", Role: "core", Port: "GE1/0/1", Rule: "link.down",
		Severity: assess.SeverityMedium, Priority: level, ObservedAt: at,
	}
}

func snapshot(records []alert.Record) alert.Snapshot {
	active := make(map[string]alert.Record)
	for _, r := range records {
		if r.State != alert.Resolved {
			active[r.Key] = r
		}
	}
	return alert.Snapshot{Active: active}
}

func window(at time.Time) alert.Silence {
	return alert.Silence{
		ID: "maintenance", Actor: "operator", Rule: "link.down",
		Device: "core", Port: "GigabitEthernet1/0/1", Reason: "cabling",
		Start: at, CreatedAt: at, End: at.Add(time.Hour),
	}
}

func TestCriticalPortSilenceScope(t *testing.T) {
	t.Parallel()
	at := time.Unix(1800000000, 0).UTC()
	issue := incident("uplink", priority.P0, at)
	mute := window(at)
	if !mute.Matches(issue, at) || mute.Matches(issue, mute.End) || mute.Matches(issue, at.Add(-time.Second)) {
		t.Fatal("expected a bounded window with canonical port matching")
	}
	for _, change := range []func(*alert.Silence){
		func(s *alert.Silence) { s.Device = ""; s.Site = "lab" },
		func(s *alert.Silence) { s.Device = ""; s.Role = "core" },
		func(s *alert.Silence) { s.Port = "" },
		func(s *alert.Silence) { s.Port = "GE1/0/2" },
		func(s *alert.Silence) { s.End = at.Add(25 * time.Hour) },
		func(s *alert.Silence) { s.Generation = "earlier" },
		func(s *alert.Silence) { s.Rule = "link" },
		func(s *alert.Silence) { s.Key = "other" },
		func(s *alert.Silence) { s.CanceledAt = at },
	} {
		candidate := mute
		change(&candidate)
		if candidate.Matches(issue, at) {
			t.Errorf("overbroad critical mute: %+v", candidate)
		}
	}
	for _, change := range []func(*alert.Silence){
		func(s *alert.Silence) { s.Actor = "" },
		func(s *alert.Silence) { s.Reason = " " },
		func(s *alert.Silence) { s.Device = "" },
		func(s *alert.Silence) { s.Rule = "*" },
		func(s *alert.Silence) { s.End = s.Start },
		func(s *alert.Silence) { s.End = at.Add(8 * 24 * time.Hour) },
	} {
		candidate := mute
		change(&candidate)
		if err := candidate.Validate(); !errors.Is(err, alert.ErrInvalid) {
			t.Errorf("bad mute accepted: %+v", candidate)
		}
	}
}

func TestCriticalSubObjectRequiresExactIssue(t *testing.T) {
	t.Parallel()
	at := time.Unix(1800000000, 0).UTC()
	x := incident("member-1", priority.P0, at)
	x.Port, x.Rule, x.SubObject = "", "stack.mad_status", true
	mute := window(at)
	mute.Port, mute.Rule = "", x.Rule
	if mute.Matches(x, at) {
		t.Fatal("device mute swallowed a member-specific critical alarm")
	}
	mute.Key = x.Key
	if !mute.Matches(x, at) {
		t.Fatal("exact key did not mute the selected member")
	}
	x.Key = "member-2"
	if mute.Matches(x, at) {
		t.Fatal("another member of the same stack was suppressed")
	}
	x.Port, mute.Port, mute.Key = "GE1/0/1", "GE1/0/1", ""
	if mute.Matches(x, at) {
		t.Fatal("a port selector is not an exact sub-object identity")
	}
}

func TestCriticalMemberAppearsDuringDeviceMaintenance(t *testing.T) {
	t.Parallel()
	at := time.Unix(1800000000, 0).UTC()
	x := incident("member-1", priority.P1, at)
	x.Port, x.Rule, x.SubObject = "", "stack.mad_status", true
	mute := window(at)
	mute.Port, mute.Rule = "", x.Rule
	s := alert.Snapshot{Silences: []alert.Silence{mute}}
	rows := alert.Evaluate(s, alert.Round{At: at, Issues: []alert.Issue{x}})
	if len(rows) != 1 || rows[0].SilenceID != mute.ID {
		t.Fatalf("maintenance did not cover initial alarm: %+v", rows)
	}
	s.Active = snapshot(rows).Active
	x.ObservedAt = at.Add(time.Minute)
	y := x
	y.Priority, y.Key = priority.P0, "member-2"
	rows = alert.Evaluate(s, alert.Round{At: x.ObservedAt, Issues: []alert.Issue{x, y}})
	if len(rows) != 2 || rows[0].Key != y.Key || rows[0].Disposition != alert.Notify ||
		rows[0].MutedDuring(s.Silences, at, mute.End) != "" || rows[1].Disposition != alert.Silenced {
		t.Fatalf("new critical member hidden by device maintenance: %+v", rows)
	}
}

func TestEscalationBreaksExistingSilence(t *testing.T) {
	t.Parallel()
	at := time.Unix(1800000000, 0).UTC()
	first := incident("a", priority.P1, at)
	s := alert.Snapshot{Silences: []alert.Silence{window(at)}}
	for i, want := range []string{alert.Silenced, alert.Notify, alert.Repeat} {
		first.ObservedAt = at.Add(time.Duration(i) * time.Minute)
		if i == 1 {
			first.Priority = priority.P0
		}
		out := alert.Evaluate(s, alert.Round{At: first.ObservedAt, Issues: []alert.Issue{first}})
		if out[0].Disposition != want || i == 1 && out[0].State != alert.Escalated || i > 0 && out[0].SilenceID != "" {
			t.Fatalf("round %d: %+v", i, out)
		}
		s.Active = snapshot(out).Active
	}
	other := first
	other.Key = "b"
	other.Port = "GE1/0/2"
	if out := alert.Evaluate(s, alert.Round{At: first.ObservedAt, Issues: []alert.Issue{other}}); out[0].Disposition != alert.Notify {
		t.Fatal("quiet window swallowed an independent fault")
	}
}

func TestExpiryNeedsFreshObservation(t *testing.T) {
	t.Parallel()
	at := time.Unix(1800000000, 0).UTC()
	w := window(at)
	x := incident("a", priority.P1, at)
	s := alert.Snapshot{Silences: []alert.Silence{w}}
	for i, want := range []string{alert.Silenced, alert.Repeat, alert.Repeat, alert.Notify} {
		if i == 3 {
			x.ObservedAt = w.End.Add(time.Second)
		}
		out := alert.Evaluate(s, alert.Round{At: at.Add(time.Duration(i) * time.Hour), Issues: []alert.Issue{x}})
		if out[0].Disposition != want || i > 0 && out[0].SilenceID != "" || i < 3 && out[0].Occurrences != 1 {
			t.Fatalf("round %d: %+v", i, out)
		}
		s.Active = snapshot(out).Active
	}
}

func TestDirectDependenciesAndRecovery(t *testing.T) {
	t.Parallel()
	at := time.Unix(1800000000, 0).UTC()
	failure := incident("main", priority.P0, at)
	failure.Group, failure.Primary = "lag", true
	child := incident("child", priority.P1, at)
	child.Group = "lag"
	independent := incident("peer", priority.P0, at)
	independent.Group = "lag"
	preexisting := incident("prior", priority.P1, at.Add(-time.Minute))
	preexisting.Group = "lag"
	out := alert.Evaluate(alert.Snapshot{}, alert.Round{At: at, Issues: []alert.Issue{child, preexisting, independent, failure}})
	s := snapshot(out)
	if s.Active["main"].Count != 2 || s.Active["child"].Parent != "main" || s.Active["child"].Disposition != alert.Inhibited ||
		s.Active["peer"].Disposition != alert.Notify || s.Active["prior"].Disposition != alert.Notify {
		t.Fatalf("unexpected suppression: %+v", out)
	}
	child.ObservedAt = at.Add(time.Minute)
	out = alert.Evaluate(s, alert.Round{At: child.ObservedAt, Issues: []alert.Issue{child}, Resolved: []string{"main", "main"}})
	if len(out) != 2 || out[0].State != alert.Resolved || out[1].Disposition != alert.Notify || out[1].Parent != "" {
		t.Fatalf("surviving child should be notified independently: %+v", out)
	}
	if got := alert.Evaluate(s, alert.Round{At: child.ObservedAt}); len(got) != 0 || len(s.Active) != 4 {
		t.Fatal("an omitted observation resolved or mutated an issue")
	}
}

func TestRepeatAndDigestClocks(t *testing.T) {
	t.Parallel()
	at := time.Unix(1800000000, 0).UTC()
	var s alert.Snapshot
	for i := range 20 {
		now := at.Add(time.Duration(i) * time.Minute)
		p0 := incident("urgent", priority.P0, now)
		a, b := incident("a", priority.P2, now), incident("b", priority.P2, now)
		out := alert.Evaluate(s, alert.Round{At: now, Issues: []alert.Issue{b, p0, a, p0}})
		if len(out) != 3 || out[0].Occurrences != i+1 || (out[0].Disposition == alert.Notify) != (i == 0 || i == 15) {
			t.Fatalf("round %d: repeat clock lost: %+v", i, out)
		}
		if i == 0 {
			if out[1].Count != 2 || out[1].Disposition != alert.Digest || out[2].Disposition != alert.Grouped {
				t.Fatalf("digest mismatch: %+v", out)
			}
		} else if out[1].Disposition != alert.Repeat || out[2].Disposition != alert.Repeat {
			t.Fatalf("digest delivered twice: %+v", out)
		}
		s = snapshot(out)
	}
}

func storm(n int) alert.Round {
	at := time.Unix(1800000000, 0).UTC()
	items := make([]alert.Issue, n+1)
	for i := range n {
		items[i] = incident(strconv.Itoa(i), priority.P3, at)
		items[i].Port = "GE1/0/" + strconv.Itoa(i+1)
	}
	items[n] = incident("core", priority.P0, at)
	return alert.Round{Batch: "network", At: at, Issues: items}
}

func TestStormKeepsCoreFailureFirst(t *testing.T) {
	t.Parallel()
	const n = 1000
	round := storm(n)
	d := alert.Evaluate(alert.Snapshot{}, round)
	if len(d) != n+1 || d[0].Key != "core" || d[0].Disposition != alert.Notify ||
		slices.ContainsFunc(d[1:], func(r alert.Record) bool { return r.Disposition != alert.Recorded }) {
		t.Fatal("storm leaked ordinary notifications or buried the primary")
	}
}

func BenchmarkAlertStorm(b *testing.B) {
	r := storm(10000)
	b.ReportAllocs()
	for b.Loop() {
		if rows := alert.Evaluate(alert.Snapshot{}, r); len(rows) != 10001 || rows[0].Key != "core" {
			b.Fatal("lost incident")
		}
	}
}

func TestCachedEvidenceReclassifiedWithoutNewSample(t *testing.T) {
	t.Parallel()
	at := time.Unix(1800000000, 0).UTC()
	issue := incident("core", priority.P1, at)
	s := alert.Snapshot{Silences: []alert.Silence{window(at)}}
	s.Active = snapshot(alert.Evaluate(s, alert.Round{At: at, Issues: []alert.Issue{issue}})).Active
	issue.Priority = priority.P0
	changed := alert.Evaluate(s, alert.Round{At: at.Add(time.Minute), Issues: []alert.Issue{issue}})
	if len(changed) != 1 || changed[0].Disposition != alert.Notify || changed[0].State != alert.Escalated || changed[0].Occurrences != 1 || changed[0].SilenceID != "" {
		t.Fatalf("policy elevation misclassified: %+v", changed)
	}
	s.Active = snapshot(changed).Active
	issue.Generation = "core-2"
	s.Silences[0].Generation = "core-1"
	now := at.Add(2 * time.Minute)
	issue.ObservedAt = now
	changed = alert.Evaluate(s, alert.Round{At: now, Issues: []alert.Issue{issue}})
	if changed[0].State != alert.New || changed[0].Occurrences != 1 || changed[0].Disposition != alert.Notify {
		t.Fatalf("replacement inherited old incident or silence: %+v", changed)
	}
}

func TestNoPropagationOfMuteToIndependentFaults(t *testing.T) {
	t.Parallel()
	at := time.Unix(1800000000, 0).UTC()
	main := incident("primary", priority.P0, at)
	main.Group, main.Primary = "group", true
	child := incident("member", priority.P1, at)
	child.Group, child.Port = "group", "GE1/0/2"
	r := alert.Round{At: at, Issues: []alert.Issue{main, child}}
	s := alert.Snapshot{Silences: []alert.Silence{window(at)}}
	out := alert.Evaluate(s, r)
	if out[0].Disposition != alert.Silenced || out[1].Disposition != alert.Notify {
		t.Fatalf("mute spread: %v", out)
	}
	s.Silences[0].Port = child.Port
	out = alert.Evaluate(s, r)
	if out[0].Disposition != alert.Notify || out[1].Disposition != alert.Silenced {
		t.Fatalf("child swallowed primary: %v", out)
	}
}

func TestNoReplayOfEvidenceCollectedDuringMaintenance(t *testing.T) {
	t.Parallel()
	at := time.Unix(1800000000, 0).UTC()
	s := alert.Snapshot{Silences: []alert.Silence{window(at)}}
	issue := incident("a", priority.P1, at)
	s.Active = snapshot(alert.Evaluate(s, alert.Round{At: at, Issues: []alert.Issue{issue}})).Active
	issue.ObservedAt = at.Add(time.Minute)
	now := at.Add(2 * time.Hour)
	if got := alert.Evaluate(s, alert.Round{At: now, Issues: []alert.Issue{issue}}); got[0].Disposition != alert.Repeat || !got[0].PendingFresh {
		t.Fatalf("stale cached interruption was sent: %v", got)
	}
}

func TestSilenceDoesNotMatchNewRuleOnSameInterface(t *testing.T) {
	t.Parallel()
	at := time.Unix(1800000000, 0).UTC()
	s := alert.Snapshot{Silences: []alert.Silence{window(at)}}
	muted := incident("a", priority.P0, at)
	other := incident("b", priority.P0, at)
	other.Rule = "stp.down_port"
	out := alert.Evaluate(s, alert.Round{At: at, Issues: []alert.Issue{other, muted}})
	if out[0].Disposition != alert.Silenced || out[1].Disposition != alert.Notify {
		t.Fatalf("maintenance spread to different rule: %v", out)
	}
	s.Silences[0].Key = "a"
	other.Rule = muted.Rule
	out = alert.Evaluate(s, alert.Round{At: at, Issues: []alert.Issue{other, muted}})
	if out[0].Disposition != alert.Silenced || out[1].Disposition != alert.Notify {
		t.Fatalf("maintenance spread to different observation key: %v", out)
	}
}

func TestDelayedFirstObservationWaitsForPostMaintenanceEvidence(t *testing.T) {
	t.Parallel()
	at := time.Unix(1800000000, 0).UTC()
	mute := window(at)
	for _, tc := range []struct {
		name   string
		sample time.Time
	}{
		{"before", at.Add(-time.Second)},
		{"during", at.Add(time.Minute)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := alert.Snapshot{Silences: []alert.Silence{mute}}
			issue := incident("a", priority.P1, tc.sample)
			issue.Group, issue.Primary = "lag", true
			independent := incident("b", priority.P1, mute.End)
			independent.Port, independent.Group = "GE1/0/2", issue.Group
			rows := alert.Evaluate(s, alert.Round{At: mute.End, Issues: []alert.Issue{issue, independent}})
			if len(rows) != 2 || rows[0].Disposition != alert.Repeat || !rows[0].PendingFresh || rows[0].SilenceID != "" || !rows[0].LastNotified.IsZero() {
				t.Fatalf("decision on delayed evidence = %+v", rows)
			}
			if rows[1].Disposition != alert.Notify {
				t.Fatalf("expired evidence suppressed fresh peer = %+v", rows)
			}
			s.Active = snapshot(rows).Active
			issue.ObservedAt = mute.End
			rows = alert.Evaluate(s, alert.Round{At: mute.End.Add(time.Second), Issues: []alert.Issue{issue}})
			if len(rows) != 1 || rows[0].Disposition != alert.Notify || rows[0].PendingFresh {
				t.Fatalf("post-maintenance observation suppressed = %+v", rows)
			}
		})
	}
}
