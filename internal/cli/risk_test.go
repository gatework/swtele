package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/event"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/lifecycle"
	"github.com/gatework/netops/v2/report"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/store"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/query"
)

type riskLedger struct {
	home  string
	store *store.Store
}

func (l riskLedger) database() string {
	return filepath.Join((nboot.Env{Home: l.home}).DataRoot(), "default.sqlite")
}

func newRiskLedger(t *testing.T) riskLedger {
	t.Helper()
	home := t.TempDir()
	s, err := store.Open((nboot.Env{Home: home, App: "swtele"}).ToolDir(""))
	if err != nil {
		t.Fatal(err)
	}
	return riskLedger{home, s}
}

func (l riskLedger) save(t *testing.T, devs ...*swtele.Device) string {
	t.Helper()
	m, err := l.store.Save(t.Context(), devs[0].Observed, "", devs, nil)
	if err != nil {
		t.Fatal(err)
	}
	return m.Batch
}

func (l riskLedger) run(t *testing.T, wantCode int, out any, args ...string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := Run(t.Context(), append(args, "--json"), Env{Home: l.home, Stdout: &stdout, Stderr: &stderr})
	if code != wantCode {
		t.Fatalf("%v: exit %d, want %d; outputs %s %s", args, code, wantCode, stdout.String(), stderr.String())
	}
	var doc struct{ Result json.RawMessage }
	if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(doc.Result, out); err != nil {
		t.Fatalf("%v: invalid result %s: %v", args, doc.Result, err)
	}
}

func counterSwitch(at time.Time, crc uint64) *swtele.Device {
	d := swtele.New(device.Device{Mgmt: netip.MustParseAddr("192.0.2.1"), Name: "edge"}, at)
	for _, dim := range []evidence.Dimension{swtele.DimInterfaces, swtele.DimCounters} {
		d.Observe(dim, evidence.StatusComplete)
		d.Collect(dim, at)
	}
	i := d.Interfaces.Ensure("GE1/0/1")
	i.Kind, i.Oper = swtele.KindPhysical, swtele.StateUp
	i.Counters.CRC = swtele.Some(crc)
	i.Counters.In.Packets = swtele.Some[uint64](crc*20 + 1000)
	return d
}

func TestRiskReportAndCounterTransitions(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var batches []string
	for n, crc := range []uint64{50, 100, 150, 150, 170, 0, 20, 20} {
		d := counterSwitch(at.Add(time.Duration(n)*time.Hour), crc)
		if n == 7 {
			d.Collected[swtele.DimCounters] = at.Add(6 * time.Hour)
		}
		batches = append(batches, l.save(t, d))
	}
	var fs []assess.Finding
	l.run(t, ExitFindings, &fs, "risk", "--batch", batches[2], "--severity", "high", "--fail-on", "high")
	if len(fs) != 1 || fs[0].Rule != "counters.error_growth" {
		t.Fatalf("high risks: %+v", fs)
	}
	l.run(t, 0, &fs, "risk", "--batch", batches[2], "--sort", "数量", "--limit", "1")
	if len(fs) != 1 {
		t.Fatalf("risk JSON page has %d findings", len(fs))
	}
	var doc report.Document
	l.run(t, ExitFindings, &doc, "report", "--batch", batches[2], "--severity", "high", "--fail-on", "high")
	if !slices.ContainsFunc(doc.Sections[0].Table.Rows, func(row []string) bool { return slices.Contains(row, "counters.error_growth") }) {
		t.Fatalf("report omitted growth: %+v", doc)
	}
	for _, tc := range []struct {
		n    int
		flag string
		want int
	}{
		{1, "--new", 0}, {2, "--new", 0}, {3, "--resolved", 1}, {4, "--new", 1},
		{5, "--resolved", 0}, {6, "--new", 0}, {7, "--resolved", 0},
	} {
		code := ExitOK
		if tc.n == 1 || tc.n >= 5 {
			code = ExitError
		}
		l.run(t, code, &fs, "risk", "--rule", "counters.error_growth", "--batch", batches[tc.n], tc.flag)
		if len(fs) != tc.want {
			t.Errorf("batch %d %s: %+v, want %d", tc.n, tc.flag, fs, tc.want)
		}
	}
}

func TestRiskRequiresMeasuredHistoryAndDirection(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for n := range 3 {
		d := counterSwitch(at.Add(time.Duration(n)*time.Hour), 1200)
		d.Observe(swtele.DimRates, evidence.StatusComplete)
		d.Collect(swtele.DimRates, d.Observed)
		i := d.Interfaces.Get("GE1/0/1")
		i.Rates.Window = 5 * time.Minute
		i.Speed = swtele.Some[uint64](1000)
		switch n {
		case 0:
			i.Rates.InBps, i.Rates.OutBps = swtele.Some(100.), swtele.Some(900.)
		case 1:
			i.Rates.InBps, i.Rates.OutBps = swtele.Some(900.), swtele.Some(100.)
		case 2:
			i.Counters.CRC = swtele.Opt[uint64]{}
		}
		l.save(t, d)
		if n == 0 {
			continue
		}
		for _, tc := range []struct{ flag, direction string }{{"--new", "入"}, {"--resolved", "出"}} {
			var fs []assess.Finding
			code := ExitOK
			if n == 2 && tc.flag == "--resolved" {
				code = ExitError
			}
			l.run(t, code, &fs, "risk", "--rule", "counters.error_history,capacity.utilization", "--severity", "low", tc.flag)
			if n == 1 && (len(fs) != 1 || findingField(fs[0], "direction") != tc.direction) || n == 2 && len(fs) != 0 {
				t.Fatalf("sample %d %s: %+v", n, tc.flag, fs)
			}
		}
	}
}

func cpuSwitch(at time.Time, mgmt, name string, cpu float64) *swtele.Device {
	d := swtele.New(device.Device{Mgmt: netip.MustParseAddr(mgmt), Name: name}, at)
	d.Observe(swtele.DimCPU, evidence.StatusComplete)
	d.Collect(swtele.DimCPU, at)
	d.System.CPU = []swtele.CPULoad{{Now: swtele.Some(cpu)}}
	return d
}

func TestRiskTransitionsUseDeviceAndRuleEvidence(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	const a, b = "192.0.2.1", "192.0.2.2"
	l.save(t, cpuSwitch(at, a, "edge", 99), cpuSwitch(at, b, "edge", 10))
	at = at.Add(time.Hour)
	l.save(t, cpuSwitch(at, a, "edge", 10), cpuSwitch(at, b, "edge", 99))
	var fs []assess.Finding
	for _, tc := range []struct{ flag, host string }{{"--new", b}, {"--resolved", a}} {
		l.run(t, ExitOK, &fs, "risk", "--rule", "health.cpu", tc.flag)
		if len(fs) != 1 || findingField(fs[0], "mgmt") != tc.host {
			t.Fatalf("%s: %+v", tc.flag, fs)
		}
	}
	at = at.Add(time.Hour)
	l.save(t, cpuSwitch(at, b, "renamed", 95))
	for _, flag := range []string{"--new", "--resolved"} {
		l.run(t, ExitOK, &fs, "risk", "--rule", "health.cpu", flag)
		if len(fs) != 0 {
			t.Fatalf("rename or missing device reported %s: %+v", flag, fs)
		}
	}
	at = at.Add(time.Hour)
	partial := cpuSwitch(at, b, "renamed", 10)
	partial.Observe(swtele.DimCPU, evidence.StatusPartial)
	l.save(t, partial)
	l.run(t, ExitError, &fs, "risk", "--rule", "health.cpu", "--resolved")
	if len(fs) != 0 {
		t.Fatalf("partial CPU resolved: %+v", fs)
	}
	at = at.Add(time.Hour)
	healthy := cpuSwitch(at, b, "renamed", 90)
	parent := l.save(t, healthy)
	l.run(t, ExitError, &fs, "risk", "--rule", "health.cpu", "--new")
	if len(fs) != 0 {
		t.Fatalf("partial previous CPU reported as new: %+v", fs)
	}
	at = at.Add(time.Hour)
	renewed := cpuSwitch(at, a, "edge", 10)
	m := ledger.Manifest{At: at, Parent: parent, Refreshed: &ledger.Refreshed{}, Failed: []string{b}}
	if _, err := l.store.Publish(t.Context(), parent, m, []*swtele.Device{renewed}, nil); err != nil {
		t.Fatal(err)
	}
	l.run(t, ExitError, &fs, "risk", "--rule", "health.cpu", "--resolved")
	if len(fs) != 0 {
		t.Fatalf("failed device resolved: %+v", fs)
	}
	var low []query.DeviceRow
	l.run(t, ExitError, &low, "devices", "--score-below", "50")
	if len(low) != 0 {
		t.Fatalf("unavailable device received a low score: %+v", low)
	}
}

func TestRiskComparesBothLifecycleVerdicts(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	settings := filepath.Join(l.home, "settings.yml")
	if err := os.WriteFile(settings, []byte("lifecycle: lifecycle.yml\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The settings now point at a different policy. Both sides must still
	// replay the rule that was frozen when each batch was published.
	if err := os.WriteFile(filepath.Join(l.home, "lifecycle.yml"), []byte("rules: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	published := []byte("rules:\n  - name: baseline\n    blocked: ['1.0']\n")
	var previous string
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var batches []string
	for n, v := range []string{"2.0", "1.0", "1.0", "", "1.0", "2.0"} {
		d := cpuSwitch(at.Add(time.Duration(n)*time.Hour), "192.0.2.1", "edge", 10)
		d.System.Version = v
		if v != "" {
			d.Observe(swtele.DimVersion, evidence.StatusComplete)
			d.Collect(swtele.DimVersion, d.Observed)
		}
		m, err := l.store.Publish(t.Context(), previous, ledger.Manifest{At: d.Observed, LifecyclePolicy: published}, []*swtele.Device{d}, nil)
		if err != nil {
			t.Fatal(err)
		}
		previous = m.Batch
		batches = append(batches, m.Batch)
	}
	for _, tc := range []struct {
		n    int
		flag string
		want int
	}{
		{1, "--new", 1}, {2, "--new", 0}, {3, "--resolved", 0}, {4, "--new", 0}, {5, "--resolved", 1},
	} {
		var fs []assess.Finding
		code := ExitOK
		if tc.n == 3 || tc.n == 4 {
			code = ExitError
		}
		l.run(t, code, &fs, "risk", "--settings", settings, "--batch", batches[tc.n], "--rule", "lifecycle.blocked", tc.flag)
		if len(fs) != tc.want {
			t.Fatalf("batch %d %s: %+v, want %d", tc.n, tc.flag, fs, tc.want)
		}
	}
}

func TestWatchAssessesPinnedParentAndLifecycleAfterPrune(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	d := counterSwitch(at, 5)
	d.Identity.Platform, d.Identity.Version = "h3c", "1.0"
	l.save(t, d)
	a := &app{env: Env{Home: l.home, Now: time.Now}}
	r, err := a.load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	policy, err := lifecycle.Compile(lifecycle.Policy{Rules: []lifecycle.Rule{{Name: "baseline", Blocked: []string{"1.0"}}}})
	if err != nil {
		t.Fatal(err)
	}
	r.Lifecycle, r.App.Retain = &policy, 1
	r.App.PublishedLifecycle, err = policy.Encode()
	if err != nil {
		t.Fatal(err)
	}
	round := refreshInputs(t, at)
	round.input.Outputs = []capture.Output{{Command: "display version", Raw: "H3C Comware Software, Version 1.0\nH3C LAB uptime is 5 days", RecordedAt: at.Add(time.Hour)}, {Command: "display interface", RecordedAt: at.Add(time.Hour), Raw: "GigabitEthernet1/0/1\nCurrent state: UP\nLine protocol state: UP\n Input (total):  9000 packets, 900000 bytes\n Input:  100 input errors, 0 runts, 0 giants, 0 throttles\n 100 CRC, 0 frame, - overruns, 0 aborts\n"}}
	r.App.Collector = round
	var rules []string
	bus, err := event.NewBus(event.Route{Name: "test", Sink: event.SinkFunc(func(_ context.Context, events []event.Event) error {
		for _, e := range events {
			rule, _, _ := strings.Cut(e.Summary, "：")
			rules = append(rules, rule)
		}
		return nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	summary, err := a.watchRun(t.Context(), r, bus, device.Selector{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	batches, err := l.store.Batches()
	if err != nil || len(batches) != 1 || !strings.Contains(summary, "高危发现 2") ||
		!slices.Contains(rules, "counters.error_growth") || !slices.Contains(rules, "lifecycle.blocked") {
		t.Fatalf("retained %v (%v), %s, events %v", batches, err, summary, rules)
	}
}

func TestOpticalComparisonRequiresSamePortAndLane(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	at := time.Unix(1800000000, 0)
	save := func(lane int, power swtele.Opt[float64], alarm bool) string {
		at = at.Add(time.Hour)
		d := counterSwitch(at, 0)
		d.Observe(swtele.DimOptics, evidence.StatusComplete)
		d.Collect(swtele.DimOptics, at)
		val := swtele.Reading{Value: power, Th: swtele.Thresholds{LowWarn: swtele.Some(-10.)}}
		if alarm {
			val.Value = swtele.Some(-12.)
		}
		d.Interfaces.Get("GE1/0/1").Optics = &swtele.Transceiver{Present: true, DOM: swtele.DOMSupported, Lanes: []swtele.Lane{{Index: lane, RxPower: val}}}
		return l.save(t, d)
	}
	save(0, swtele.Opt[float64]{}, true)
	missing := save(1, swtele.Some(-4.), false)
	check := func(batch, flag string, wantCode, wantFindings, wantGaps int) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		code := Run(t.Context(), []string{"risk", "--batch", batch, "--rule", "optics.rx_power", flag, "--json"}, Env{Home: l.home, Stdout: &stdout, Stderr: &stderr})
		var doc struct {
			Result    []assess.Finding
			Freshness struct {
				Gaps []findingGap `json:"not_comparable"`
			}
		}
		if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil || code != wantCode || len(doc.Result) != wantFindings || len(doc.Freshness.Gaps) != wantGaps {
			t.Fatalf("exit %d %s %s", code, &stdout, &stderr)
		}
		for _, g := range doc.Freshness.Gaps {
			if g.Lane != "0" || g.Reason != "missing_sample" {
				t.Fatalf("wrong gap: %+v", g)
			}
		}
	}
	check(missing, "--resolved", ExitError, 0, 1)
	again := save(0, swtele.Opt[float64]{}, true)
	check(again, "--new", ExitError, 0, 1)
	normal := save(0, swtele.Some(-4.), false)
	check(normal, "--resolved", ExitOK, 1, 0)
	same := save(0, swtele.Some(-4.), false)
	check(same, "--resolved", ExitOK, 0, 0)
	check(save(0, swtele.Opt[float64]{}, true), "--new", ExitOK, 1, 0)
}
