package cli

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/alert"
	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/priority"
)

func triageSwitch(at time.Time, host, role string, oper swtele.State) *swtele.Device {
	d := counterSwitch(at, 100)
	d.Identity.Mgmt = netip.MustParseAddr(host)
	d.Identity.Role = role
	d.Identity.Name = role
	d.Identity.Site = "west"
	i := d.Interfaces.Get("GE1/0/1")
	i.Admin, i.Oper = swtele.StateUp, oper
	return d
}

func TestTriagePrioritiesAndComparison(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	at := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	save := func(offset time.Duration, oper swtele.State) string {
		stamp := at.Add(offset)
		return l.save(t, triageSwitch(stamp, "192.0.2.1", "access", oper), triageSwitch(stamp, "192.0.2.2", "core", oper))
	}
	save(0, swtele.StateUp)
	down := save(time.Minute, swtele.StateDown)
	up := save(2*time.Minute, swtele.StateUp)
	var doc triageDocument
	l.run(t, 0, &doc, "risk", "--triage", "--batch", down, "--explain")
	if len(doc.Rows) != 1 || doc.Total != 2 || doc.Deferred != 1 || doc.Rows[0].Priority != priority.P1 || doc.Rows[0].State != alert.New ||
		doc.Rows[0].Role != "core" || len(doc.Rows[0].Reasons) == 0 || !strings.Contains(doc.Rows[0].Next, down) {
		t.Fatalf("duty page: %+v", doc)
	}
	l.run(t, 0, &doc, "risk", "--triage", "--batch", down, "--rule", "link.down", "--new", "--offset", "1", "--limit", "1")
	if doc.Total != 2 || len(doc.Rows) != 1 || doc.Rows[0].Priority != priority.P3 {
		t.Fatalf("low priority detail: %+v", doc)
	}
	l.run(t, 0, &doc, "risk", "--triage", "--batch", up, "--rule", "link.down", "--resolved")
	if doc.Total != 2 || len(doc.Rows) != 2 || doc.Rows[0].State != alert.Resolved {
		t.Fatalf("recovery: %+v", doc)
	}
}

func TestTriageComparisonRejectsRepeatedEvidence(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	at := time.Date(2026, 2, 2, 3, 0, 0, 0, time.UTC)
	for n, crc := range []uint64{10, 50, 90, 90} {
		d := counterSwitch(at.Add(time.Duration(n)*time.Minute), crc)
		if n == 3 {
			d.Collected[swtele.DimCounters] = at.Add(2 * time.Minute)
		}
		l.save(t, d)
	}
	var doc triageDocument
	l.run(t, 0, &doc, "risk", "--triage", "--resolved")
	if doc.Total != 0 || doc.Unverified == 0 {
		t.Fatalf("duplicate sample cannot clear growth: %+v", doc)
	}
}

func writeAssuranceSettings(t *testing.T, l riskLedger, files map[string]string) {
	t.Helper()
	root := filepath.Join(l.home, ".gatework")
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestTriageCollectionUsesNativeRuntimeOnly(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	writeAssuranceSettings(t, l, map[string]string{"swtele.yml": "inventory: devices.yml\n",
		"devices.yml": "devices:\n  - {name: edge, mgmt: 192.0.2.1, platform: h3c}\n  - {name: core, mgmt: 192.0.2.2, platform: h3c}\n"})
	var plan bootstrap.CollectionPlan
	l.run(t, 0, &plan, "risk", "--triage", "--collect", "--dry-run", "--rule", "link.down", "edge")
	if plan.Kind != "runtime" || len(plan.Devices) != 1 || plan.Devices[0].Device.Name != "edge" || len(plan.Dimensions) == 0 ||
		slices.Contains(plan.Dimensions, swtele.DimConfig) || slices.Contains(plan.Dimensions, swtele.DimCPU) {
		t.Fatalf("unexpected plan %+v", plan)
	}
	var cpu bootstrap.CollectionPlan
	l.run(t, 0, &cpu, "risk", "--triage", "--collect", "--dry-run", "--rule", "health.cpu", "edge")
	if !slices.Equal(cpu.Dimensions, []evidence.Dimension{swtele.DimCPU}) {
		t.Fatalf("unexpected CPU scope %v", cpu.Dimensions)
	}
	if _, err := l.store.Latest(t.Context()); err == nil {
		t.Error("preview published a batch")
	}
	for _, args := range [][]string{{"--dry-run"}, {"--live", "edge"}, {"--collect", "--dry-run", "--select", "name=*"}, {"--collect", "--dry-run"}, {"--collect", "--dry-run", "--rule", "config.", "edge"}, {"--priority", "P5"}, {"--silenced", "--batch", "bad"}} {
		assuranceFailure(t, l, append([]string{"risk", "--triage"}, args...)...)
	}
}

func assuranceFailure(t *testing.T, l riskLedger, args ...string) {
	t.Helper()
	var out bytes.Buffer
	if code := Run(t.Context(), args, Env{Home: l.home, Stdout: &out, Stderr: &out}); code == 0 {
		t.Fatalf("unexpected success %v: %s", args, out.String())
	}
}

func TestTriageSilenceKeepsTechnicalRiskAndAudit(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var batch string
	for i, crc := range []uint64{50, 100, 150} {
		batch = l.save(t, counterSwitch(at.Add(time.Duration(i)*time.Hour), crc))
	}
	const rule = "counters.error_growth"
	args := []string{"silence", "add", "--device", "edge", "--port", "GigabitEthernet1/0/1", "--rule", rule, "--for", "1h", "--reason", "private-note"}
	var item silenceEntry
	l.run(t, 0, &item, append(args, "--dry-run")...)
	if !item.Preview || item.Matches != 1 || item.ID != "" {
		t.Fatalf("preview %+v", item)
	}
	var list []silenceEntry
	l.run(t, 0, &list, "silence", "list")
	if len(list) != 0 {
		t.Fatal("dry-run persisted")
	}
	item = silenceEntry{}
	l.run(t, 0, &item, args...)
	if item.ID == "" || item.Preview || item.Matches != 1 {
		t.Fatalf("add %+v", item)
	}
	var doc triageDocument
	l.run(t, ExitFindings, &doc, "risk", "--triage", "--fail-on", "high")
	if len(doc.Rows) != 0 || doc.Silenced != 1 {
		t.Fatalf("dashboard %+v", doc)
	}
	l.run(t, 0, &doc, "risk", "--triage", "--silenced")
	if len(doc.Rows) != 1 || doc.Rows[0].SilenceID != item.ID {
		t.Fatalf("muted %+v", doc)
	}
	doc = triageDocument{}
	l.run(t, 0, &doc, "risk", "--triage", "--batch", batch)
	if len(doc.Rows) != 1 || doc.Rows[0].SilenceID != "" {
		t.Fatalf("historical replay %+v", doc)
	}
	var original []json.RawMessage
	l.run(t, 0, &original, "risk", "--detail", "--rule", rule)
	if len(original) != 1 {
		t.Fatal("technical evidence vanished")
	}
	var raw json.RawMessage
	l.run(t, 0, &raw, "silence", "show", item.ID)
	if bytes.Contains(raw, []byte("private-note")) || bytes.Contains(raw, []byte("uid:")) {
		t.Fatal("audit metadata leaked")
	}
	l.run(t, 0, &item, "silence", "cancel", item.ID, "--reason", "maintenance completed")
	if item.State != "canceled" || item.CanceledAt.IsZero() {
		t.Fatal("cancellation not visible")
	}
	l.run(t, 0, &doc, "risk", "--triage")
	if len(doc.Rows) != 1 || doc.Silenced != 0 {
		t.Fatalf("after cancel %+v", doc)
	}
}

func TestTriageExplicitOverrideAndUnknownEvidence(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	writeAssuranceSettings(t, l, map[string]string{"swtele.yml": "priority: priority.yml\nalerts:\n  mode: shadow\n  reminders: {p0: 10m}\n",
		"priority.yml": "overrides:\n  - match: {device: '192.0.2.1', port: GE1/0/1}\n    importance: critical\n    service: private-service\n"})
	now := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	d := triageSwitch(now, "192.0.2.1", "access", swtele.StateDown)
	l.save(t, d)
	var doc triageDocument
	l.run(t, 0, &doc, "risk", "--triage", "--explain")
	if len(doc.Rows) != 1 || doc.Rows[0].Priority != priority.P1 || doc.Rows[0].State != unverified || strings.Contains(strings.Join(doc.Rows[0].Reasons, ""), "private-service") {
		t.Fatalf("override or explanation: %+v", doc)
	}
	d = triageSwitch(now.Add(time.Minute), "192.0.2.1", "access", swtele.StateUp)
	d.Coverage = evidence.Coverage{}
	l.save(t, d)
	l.run(t, 0, &doc, "risk", "--triage", "--resolved")
	if doc.Total != 0 || doc.InterfaceGaps != 1 || doc.Unverified == 0 {
		t.Fatalf("premature recovery: %+v", doc)
	}
}

func TestSilenceRejectsUnsafeScope(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	l.save(t, counterSwitch(time.Now(), 1))
	for _, args := range [][]string{
		{"--for", "1h", "--reason", "x"}, {"--device", "edge", "--for", "1h"},
		{"--device", "edge", "--reason", "x"}, {"--site", "*", "--for", "1h", "--reason", "x"},
		{"--device", "edge", "--for", "8d", "--reason", "x"}, {"--device", "bad", "--for", "1h", "--reason", "x"},
		{"--device", "edge", "--for", "1h", "--reason", "x", "--port", "GE1/0/9"},
		{"--device", "edge", "--for", "1h", "--reason", "x", "--rule", "link."},
	} {
		assuranceFailure(t, l, append([]string{"silence", "add", "--rule", "link.down"}, args...)...)
	}
}

func TestTriageSpecialistFollowUp(t *testing.T) {
	t.Parallel()
	l, batch := diagnosticLedger(t)
	for _, args := range [][]string{{"port", "edge", "--port", "GE1/0/1"}, {"device", "edge"}, {"errors", "edge"}, {"risk", "edge"}, {"locate", "192.0.2.10", "--vlan", "10"}} {
		text := diagnosticCLI(t, l.home, 0, args...)
		if !strings.Contains(text, "继续排查 → swtele ") || !strings.Contains(text, "--batch "+batch) || strings.Contains(text, "--collect") {
			t.Fatalf("not a pinned follow-up: %s", text)
		}
		text = diagnosticCLI(t, l.home, 0, append(args, "--quiet")...)
		if strings.Contains(text, "继续排查 →") {
			t.Fatalf("quiet suggestion: %s", text)
		}
	}
}

func TestTriageKeepsIndependentCriticalFaultsAheadOfStorm(t *testing.T) {
	t.Parallel()
	var rows []alert.Record
	for i := range 10000 {
		x := alert.Issue{Key: strconv.Itoa(i), Priority: priority.P2, Site: "dc", Rule: "link.down"}
		rows = append(rows, alert.Record{Issue: x, Disposition: alert.Repeat, Count: 1})
	}
	critical := alert.Issue{Key: "critical", Priority: priority.P0, Site: "dc", Rule: "link.down"}
	rows = append(rows, alert.Record{Issue: critical, Disposition: alert.Notify, Count: 1})
	workflow.FoldDigestRepeats(rows)
	var doc triageDocument
	var visible []string
	opts := triageOptions{}
	for _, r := range rows {
		if opts.visible(&doc, r) {
			visible = append(visible, r.Key)
		}
	}
	if len(visible) != 2 || rows[0].Count != 10000 || doc.Grouped != 9999 || !slices.Contains(visible, "critical") {
		t.Fatalf("storm: %d visible, grouped %d", len(visible), doc.Grouped)
	}
}

func TestAssuranceSettingsValidation(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	for _, body := range []string{"alerts: {mode: automatic}", "alerts: {reminders: {p0: -1m}}", "priority: invalid.yml"} {
		writeAssuranceSettings(t, l, map[string]string{"swtele.yml": body + "\n", "invalid.yml": "roles: {core: always}\n"})
		assuranceFailure(t, l, "settings", "validate")
	}
}
