package cli

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
)

func TestTelemetrySummaryRoundTrip(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	var c workflow.TelemetryCatalog
	l.run(t, 0, &c, "telemetry", "catalog")
	if len(c.Dimensions) != 33 || len(c.Metrics) != 14 {
		t.Fatal(c)
	}
	at := time.Now().UTC().Add(-2 * time.Minute)
	var old, batch string
	for n := range 2 {
		d := counterSwitch(at.Add(time.Duration(n)*time.Minute), uint64(n))
		d.Identity.Name, d.Identity.Site, d.Identity.Role = "PRIVATE_DEVICE", "PRIVATE_SITE", "core"
		i := d.Interfaces.Ensure("GE1/0/2")
		i.Kind, i.Counters.CRC = swtele.KindPhysical, swtele.Some(uint64(10*n))
		old, batch = batch, l.save(t, d)
	}
	args := []string{"telemetry", "summary", "--metric", "crc", "--compare", old, "--batch", batch, "--site-key", workflow.SiteKey("PRIVATE_SITE"), "--role", "core", "--limit", "1"}
	raw := diagnosticCLI(t, l.home, 0, append(args, "--json")...)
	var out struct{ Result workflow.TelemetrySummary }
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatal(err)
	}
	got := out.Result
	if got.Total != 2 || got.Cursor == "" || len(got.Items) != 1 || *got.Items[0].Delta != 10 || got.Distribution.P50 != 1 || got.Distribution.Max != 10 {
		t.Fatal(raw)
	}
	for _, blocked := range []string{"192.0.2.", "PRIVATE", "\"mgmt\"", "\"environment\"", "\"target\""} {
		if strings.Contains(raw, blocked) {
			t.Fatal(raw)
		}
	}
	next := got.Items[0].NextActions[0]
	if next.Operation != "swtele.measurement" {
		t.Fatal(next)
	}
	detailArgs := []string{"measurement"}
	for k, v := range next.Arguments {
		detailArgs = append(detailArgs, "--"+k, v.(string))
	}
	var detail workflow.Measurement
	l.run(t, 0, &detail, detailArgs...)
	if detail.Delta == nil || *detail.Delta != 10 {
		t.Fatal(detail)
	}
	var another workflow.TelemetrySummary
	l.run(t, 0, &another, append(args, "--offset", "1", "--cursor", got.Cursor)...)
	if another.Total != 2 || another.Cursor != got.Cursor || len(another.Items) != 1 || *another.Items[0].Delta != 1 {
		t.Fatal(another)
	}
	diagnosticCLI(t, l.home, ExitUsage, append(args, "--offset", "1", "--cursor", got.Cursor, "--port", "GE1/0/1")...)
	if text := diagnosticCLI(t, l.home, 0, args...); !strings.Contains(text, "P95 10") || strings.Contains(text, "PRIVATE") || strings.Contains(text, "192.0.2.") {
		t.Fatal(text)
	}
}

func TestTelemetrySummaryInvalidScope(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	for _, flags := range [][]string{
		{}, {"--metric", "unknown"}, {"--metric", "crc", "--port", "PRIVATE"}, {"--metric", "crc", "--port", "192.0.2.1"}, {"--metric", "cpu", "--port", "GE1/0/1"},
		{"--metric", "crc", "--limit", "101"}, {"--metric", "crc", "--limit", "0"}, {"--metric", "crc", "--offset", "1"}, {"--metric", "crc", "--site-key", "PRIVATE"}, {"--metric", "cpu", "--role", "PRIVATE"},
	} {
		got := diagnosticCLI(t, home, ExitUsage, append([]string{"telemetry", "summary", "--json"}, flags...)...)
		if strings.Contains(got, "PRIVATE") || strings.Contains(got, "192.0.2.") {
			t.Fatal(got)
		}
	}
}
