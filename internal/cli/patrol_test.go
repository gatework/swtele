package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"slices"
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
