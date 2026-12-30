package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
)

func TestDoctorEmptyEnvironmentDoesNotInitialize(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	l := riskLedger{home: home}
	var doc doctorDocument
	l.run(t, 0, &doc, "doctor", "--retention-days", "30")
	if doc.Ledger.Batch != "" || doc.Alerts.Last != nil || len(doc.Checks) != 3 || doc.Alerts.Retention == nil {
		t.Fatalf("empty report %+v", doc)
	}
	for _, args := range [][]string{{"--batch", "old"}, {"--max-age", "0"}, {"--retention-days", "0"}, {"--retention-days", "-1"}, {"--retention-days", "9999999"}} {
		assuranceFailure(t, l, append([]string{"doctor"}, args...)...)
	}
	if files, err := os.ReadDir(home); err != nil || len(files) > 0 {
		t.Fatalf("doctor created files: %v %v", files, err)
	}
}

func TestDoctorUsesCurrentSamples(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	writeAssuranceSettings(t, l, map[string]string{
		"swtele.yml":  "inventory: devices.yml\n",
		"devices.yml": "devices:\n  - {name: edge, mgmt: 192.0.2.1, platform: h3c}\n  - {name: core, mgmt: 192.0.2.6, platform: h3c}\n",
	})
	now := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	devs := []*swtele.Device{
		triageSwitch(now, "192.0.2.1", "access", swtele.StateUp),
		triageSwitch(now, "192.0.2.2", "core", swtele.StateUp),
		triageSwitch(now, "192.0.2.3", "access", swtele.StateUp),
		triageSwitch(now, "192.0.2.4", "access", swtele.StateUp),
	}
	devs[0].Identity.Platform = "h3c"
	devs[0].Collected[swtele.DimInterfaces] = now.Add(-time.Hour)
	devs[1].Collected[swtele.DimInterfaces] = now.Add(-time.Hour - time.Second)
	devs[2].Collected[swtele.DimInterfaces] = now.Add(time.Hour)
	devs[3].Observe(swtele.DimInterfaces, evidence.StatusPartial)
	batch := l.save(t, devs...)
	var stdout, stderr bytes.Buffer
	code := Run(t.Context(), []string{"doctor", "--json", "--max-age", "1h"}, Env{Home: l.home, Now: func() time.Time { return now }, Stdout: &stdout, Stderr: &stderr})
	var doc struct{ Result doctorDocument }
	if code != 0 || json.Unmarshal(stdout.Bytes(), &doc) != nil || doc.Result.Inventory != 2 {
		t.Fatalf("doctor %d: %s %s", code, &stdout, &stderr)
	}
	h := doc.Result.Ledger
	if h.Batch != batch || h.Devices != 4 || h.Fresh != 1 || h.Stale != 1 || h.InvalidTime != 1 || h.InterfaceGaps != 1 || h.Missing != 1 || h.Changed != 0 {
		t.Fatalf("coverage %+v", h)
	}
	for _, code := range []string{"inventory_drift", "stale", "invalid_time", "interface_gaps"} {
		if !slices.ContainsFunc(doc.Result.Checks, func(c doctorCheck) bool { return c.Code == code }) {
			t.Fatalf("missing %s: %+v", code, doc.Result.Checks)
		}
	}
}

func TestDoctorWatchDecision(t *testing.T) {
	t.Parallel()
	l, now := watchRisk(t)
	a, s, as := watchSession(t, l, now)
	if _, _, err := a.watchAlerts(t.Context(), s, nil, as, nil); err != nil {
		t.Fatal(err)
	}
	var doc doctorDocument
	l.run(t, 0, &doc, "doctor", "--offline", "--retention-days", "1")
	if w := doc.Alerts.Last; w == nil || !w.Passive || !w.At.Equal(now) || w.Raw == 0 || w.Batch != doc.Ledger.Batch || doc.Alerts.Pending > 0 {
		t.Fatalf("watch summary %+v", w)
	}
	var stdout, stderr bytes.Buffer
	code := Run(t.Context(), []string{"doctor", "--retention-days", "1"}, Env{Home: l.home, Stdout: &stdout, Stderr: &stderr})
	if code != 0 || strings.Contains(stdout.String(), "private-") || !strings.Contains(stdout.String(), "影子") || !strings.Contains(stdout.String(), "仅预览，不清理") {
		t.Fatalf("doctor %d: %s %s", code, &stdout, &stderr)
	}
}
