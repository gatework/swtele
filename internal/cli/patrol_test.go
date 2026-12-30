package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/check"
	"github.com/gatework/swtele/history"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
)

func TestPatrolLedger(t *testing.T) {
	l := newRiskLedger(t)
	now := time.Now().UTC().Truncate(time.Second)
	q := patrol.Query{Now: now, Layout: nboot.Env{App: "swtele", Home: l.home, Environ: map[string]string{}}}
	read := func(q patrol.Query) patrol.Report {
		t.Helper()
		p, err := Patrol(t.Context(), q)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	if p := read(q); p.Checked != 0 || len(p.Gaps) == 0 {
		t.Fatal(p)
	}
	if _, err := os.Stat(l.database()); !os.IsNotExist(err) {
		t.Fatalf("patrol created a database: %v", err)
	}
	ctx := (operator.Operation{}).WithDeviceAuthorization(t.Context(), func(string, device.Device) bool { return false })
	if _, err := Patrol(ctx, q); !errors.Is(err, operator.ErrDenied) {
		t.Fatal("scoped read must not reveal aggregate risks")
	}
	var ids []string
	var prev string
	for i, crc := range []uint64{0, 0, 100, 100, 150, 150} {
		at := now.Add(time.Duration(i-6) * time.Minute)
		d := counterSwitch(at, crc)
		if i == 5 {
			d.Collected[swtele.DimCounters] = at.Add(-time.Minute)
		}
		batch, err := l.store.Publish(t.Context(), prev, ledger.Manifest{At: at, Previous: prev, AssessPolicy: json.RawMessage("{}")}, []*swtele.Device{d}, nil)
		if err != nil {
			t.Fatal(err)
		}
		prev = batch.Batch
		ids = append(ids, prev)
	}
	if p := read(q); p.After != prev || !slices.Contains(p.Gaps, "assessment_unavailable") {
		t.Fatal(p)
	}
	if _, err := os.Stat(l.database()); !os.IsNotExist(err) {
		t.Fatalf("unindexed query created a database: %v", err)
	}
	var fill history.BackfillResult
	l.run(t, 0, &fill, "ledger", "backfill")
	if fill.Indexed != len(ids) {
		t.Fatal(fill)
	}
	for _, tt := range []struct {
		before, after  int
		change, status string
	}{{1, 2, "new", "fail"}, {2, 3, "resolved", "pass"}, {4, 5, "incomparable", "unknown"}} {
		q.Before, q.After = ids[tt.before], ids[tt.after]
		p := read(q)
		if !slices.ContainsFunc(p.Items, func(i patrol.Item) bool {
			return i.Rule == "counters.error_growth" && i.Change == tt.change && i.Status == tt.status
		}) {
			t.Errorf("%+v: %+v", tt, p)
		}
	}
	q.Before, q.After = ids[1], ids[2]
	expired := q
	expired.Now = q.Now.Add(3 * time.Hour)
	if p := read(expired); p.Comparable || !slices.Contains(p.Gaps, "stale_evidence") || slices.ContainsFunc(p.Items, func(i patrol.Item) bool { return i.Change == "new" }) {
		t.Fatal(p)
	}
	q.Before, q.After = ids[2], "absent"
	if p := read(q); p.After != "" || p.Comparable || p.Checked != 0 {
		t.Fatal(p)
	}
	q.Before, q.After = ids[1], ids[2]
	q.Scheduled = true
	if p := read(q); !slices.Contains(p.Gaps, "ledger_receipt_mismatch") {
		t.Fatal(p)
	}
	var stdout, stderr bytes.Buffer
	env := Env{Home: l.home, Stdout: &stdout, Stderr: &stderr, Environ: map[string]string{}}
	code := Run(t.Context(), []string{"patrol", "--json"}, env)
	var doc struct{ Result patrol.Page }
	if code != term.ExitError || json.Unmarshal(stdout.Bytes(), &doc) != nil || len(doc.Result.Reports) != 1 || doc.Result.Reports[0].After != prev || doc.Result.Reports[0].Comparable {
		t.Fatalf("latest report %d: %s / %s", code, &stdout, &stderr)
	}
	for _, flag := range []string{"--batch=" + ids[0], "--settings=test.yml", "--before=" + ids[0]} {
		if code := Run(t.Context(), []string{"patrol", flag}, env); code != term.ExitUsage {
			t.Errorf("%s: %d", flag, code)
		}
	}
}

func TestPatrolTTL(t *testing.T) {
	profile := &nboot.Environment{RuntimeTTL: time.Hour, ConfigTTL: 24 * time.Hour}
	profile.Freshness.Fast = new(15 * time.Minute)
	if got := patrolTTL(profile, swtele.DimCPU, profile.RuntimeTTL); got != 15*time.Minute {
		t.Fatal(got)
	}
	if got := patrolTTL(profile, swtele.DimCounters, profile.RuntimeTTL); got != time.Hour {
		t.Fatal(got)
	}
	if got := patrolTTL(profile, swtele.DimConfig, profile.RuntimeTTL); got != 24*time.Hour {
		t.Fatal(got)
	}
}

func TestPatrolClockChecksBothEnds(t *testing.T) {
	now := time.Date(2026, 2, 17, 5, 0, 0, 0, time.UTC)
	q := patrol.Query{Now: now}
	left, right := counterSwitch(now, 0), counterSwitch(now, 0)
	right.Identity.Mgmt = netip.MustParseAddr("192.0.2.2")
	l, r := left.Identity.Mgmt.String(), right.Identity.Mgmt.String()
	m := ledger.Manifest{Devices: []string{l, r}}
	devices := map[string]deviceRules{}
	for _, d := range []*swtele.Device{left, right} {
		devices[d.Identity.Mgmt.String()] = deviceRules{assessment: workflow.DeviceAssessment{Target: &check.Target{Device: d}}}
		d.Observe(swtele.DimRates, evidence.StatusComplete)
		d.Collect(swtele.DimRates, now)
	}
	var b patrolSide
	b.devices, b.round = devices, m.Round()
	f := assess.Finding{Fields: []evidence.Field{{Key: "mgmt", Value: l}, {Key: "peer_mgmt", Value: r}}}
	dims := []evidence.Dimension{swtele.DimCounters, swtele.DimRates}
	for _, tc := range []struct {
		age  time.Duration
		want string
	}{{30 * time.Minute, ""}, {31 * time.Minute, "stale_evidence"}, {-time.Second, "future_evidence"}} {
		right.Collected[swtele.DimRates] = now.Add(-tc.age)
		if got := patrolClock(q, b, f, dims, 2*time.Hour); got != tc.want {
			t.Errorf("peer age %s: %q, want %q", tc.age, got, tc.want)
		}
	}
}

func TestPatrolMissingCounterCoverage(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	now := time.Now().UTC().Truncate(time.Second)
	q := patrol.Query{Review: true, Now: now, Layout: nboot.Env{App: "swtele", Home: l.home, Environ: map[string]string{}}}
	var ids []string
	var previous string
	for n, crc := range []uint64{0, 0, 100, 200, 0, 0} {
		at := now.Add(time.Duration(n-6) * time.Minute)
		d := counterSwitch(at, crc)
		giants := uint64(0)
		if n == 3 {
			giants = 100
		}
		d.Interfaces.Get("GE1/0/1").Counters.Giants = swtele.Some(giants)
		if n == 5 {
			d.Coverage = d.Coverage.With(swtele.DimCounters, evidence.StatusFailed)
		}
		if n == 2 {
			d.Interfaces.Get("GE1/0/1").Counters.In.Packets = swtele.Opt[uint64]{}
		}
		m, err := l.store.Publish(t.Context(), previous, ledger.Manifest{At: at, Previous: previous, AssessPolicy: json.RawMessage("{}")}, []*swtele.Device{d}, nil)
		if err != nil {
			t.Fatal(err)
		}
		previous = m.Batch
		ids = append(ids, previous)
	}
	var fill history.BackfillResult
	l.run(t, 0, &fill, "ledger", "backfill")
	for n, want := range map[int]string{2: "单次增长 · CRC", 3: "持续增长 · CRC，单次增长 · giants"} {
		q.Before, q.After = ids[n-1], ids[n]
		p, err := Patrol(t.Context(), q)
		if err != nil || !slices.ContainsFunc(p.Items, func(i patrol.Item) bool {
			return i.Rule == "counters.error_growth" && len(i.Gaps) == 0 && i.Status == "fail" && strings.Contains(i.Summary, want) && strings.Contains(i.Summary, "比率待核")
		}) {
			t.Errorf("want %s with missing denominator: %+v %v", want, p, err)
		}
	}
	q.Before, q.After = ids[3], ids[4]
	p, err := Patrol(t.Context(), q)
	if err != nil || !slices.ContainsFunc(p.Items, func(i patrol.Item) bool {
		return i.Rule == "counters.error_growth" && i.Status == "unknown" && slices.Contains(i.Gaps, "counter_reset")
	}) {
		t.Errorf("counter reset must not resolve: %+v %v", p, err)
	}
	q.Before, q.After = ids[1], ids[5]
	p, err = Patrol(t.Context(), q)
	if err != nil || !slices.Contains(p.Gaps, "incomplete_assessment") || p.Coverage["incomplete"] == 0 {
		t.Errorf("skipped rule marked healthy: %+v %v", p, err)
	}
}

func TestPatrolPortCorrelation(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	now := time.Now().UTC().Truncate(time.Second)
	q := patrol.Query{Review: true, Now: now, Layout: nboot.Env{App: "swtele", Home: l.home, Environ: map[string]string{}}}
	var previous string
	for n, crc := range []uint64{0, 0, 3000} {
		at := now.Add(time.Duration(n-3) * time.Minute)
		d := counterSwitch(at, crc)
		d.Observe(swtele.DimRates, evidence.StatusComplete)
		d.Collect(swtele.DimRates, at)
		m, err := l.store.Publish(t.Context(), previous, ledger.Manifest{At: at, Previous: previous, AssessPolicy: json.RawMessage("{}")}, []*swtele.Device{d}, nil)
		if err != nil {
			t.Fatal(err)
		}
		q.Before, q.After = previous, m.Batch
		previous = m.Batch
	}
	var fill history.BackfillResult
	l.run(t, 0, &fill, "ledger", "backfill")
	p, err := Patrol(t.Context(), q)
	if err != nil || p.Coverage["affected_ports"] != 1 || !slices.ContainsFunc(p.Items, func(i patrol.Item) bool {
		return i.Rule == "counters.error_growth" && strings.Contains(i.Summary, "同端口 2 项")
	}) {
		t.Errorf("uncorrelated counter findings: %+v %v", p, err)
	}
}

func TestPatrolSkippedCoveragePriority(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		second, third evidence.Status
		want          string
	}{
		{evidence.StatusNotRequested, evidence.StatusNotRequested, "not_requested"},
		{evidence.StatusUnsupported, evidence.StatusNotRequested, "unsupported"},
		{evidence.StatusNotRequested, evidence.StatusUnsupported, "unsupported"},
		{evidence.StatusUnsupported, evidence.StatusPartial, "incomplete"},
		{evidence.StatusFailed, evidence.StatusUnsupported, "incomplete"},
	} {
		var c evidence.Coverage
		c = c.With(swtele.DimBGP, tc.second).With(swtele.DimOSPF, tc.third)
		r := assess.RuleOutcome{State: assess.RuleSkipped, Reason: assess.ReasonInsufficientEvidence, Missing: []evidence.Dimension{swtele.DimNeighbors, check.DimRoutingPeers}}
		for range 2 {
			if got := patrolRuleCoverage(r, c); got != tc.want {
				t.Errorf("dimensions %v bgp=%s ospf=%s: got %q want %q", r.Missing, tc.second, tc.third, got, tc.want)
			}
			slices.Reverse(r.Missing)
		}
	}
}

func TestPatrolCounterRecoveryRequiresBothReceipts(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Truncate(time.Second)
	first, before, after := counterSwitch(now.Add(-2*time.Minute), 0), counterSwitch(now.Add(-time.Minute), 100), counterSwitch(now, 100)
	host := before.Identity.Mgmt.String()
	port := assess.NewSubject("device", before.Name()).Child("interface", "GE1/0/1")
	f := assess.Finding{Subject: port, Rule: "counters.error_growth", Fields: []evidence.Field{{Key: "mgmt", Value: host}, {Key: "counter", Value: "CRC"}}}
	meta := assess.Meta{ID: f.Rule, Requires: []evidence.Dimension{swtele.DimInterfaces, swtele.DimCounters}}
	key := findingKey(f)
	side := func(d, prev *swtele.Device, sampled bool) patrolSide {
		var s patrolSide
		target := &check.Target{Device: d, Prev: prev}
		s.devices = map[string]deviceRules{host: {assessment: workflow.DeviceAssessment{Target: target}, ran: map[assess.RuleID]bool{f.Rule: true}}}
		s.round = ledger.Manifest{Devices: []string{host}}.Round()
		if sampled {
			s.previousRound = s.round
		} else {
			s.previousRound = ledger.Manifest{Devices: []string{host}, SourceHosts: []string{}}.Round()
		}
		return s
	}
	for _, tc := range []struct{ a, b bool }{{false, true}, {true, false}, {true, true}} {
		a, b := side(before, first, tc.a), side(after, before, tc.b)
		a.findings = map[findingID]assess.Finding{key: f}
		p := patrol.Report{Before: "a", After: "b", Comparable: true, ObservedAt: now}
		got := projectRisk(&p, patrol.Query{Now: now, Review: true}, a, b, key, f, meta, time.Hour)
		if tc.a && tc.b {
			if got.Status != "pass" || got.Change != "resolved" {
				t.Errorf("complete intervals: %+v", got)
			}
		} else if got.Status != "unknown" || got.Change != "incomparable" || !slices.Contains(got.Gaps, "missing_baseline") {
			t.Errorf("predecessor receipts %+v: %+v", tc, got)
		}
	}
}
