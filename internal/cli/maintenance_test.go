package cli

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
)

func TestMaintenanceCLI(t *testing.T) {
	t.Parallel()
	l, batch := diagnosticLedger(t)
	args := []string{"impact", "edge", "--port", "GE1/0/1", "--maintenance", "--batch", batch, "--vlan", "10"}
	var out, log bytes.Buffer
	env := Env{Home: l.home, Stdout: &out, Stderr: &log, Suite: true}
	if code := Run(t.Context(), args, env); code != 0 {
		t.Fatalf("text exit=%d %s", code, &log)
	}
	text := out.String()
	for _, part := range []string{"离线检修", "业务连通性未验证", "观测已过期", "下一步 netops swtele impact", "--maintenance --detail", "--vlan 10", "--batch " + batch, "--device-key"} {
		if !strings.Contains(text, part) {
			t.Fatalf("missing %q: %s", part, text)
		}
	}
	if strings.Count(text, "下一步") != 1 {
		t.Fatal(text)
	}
	var response struct {
		Next []workflow.Action `json:"next_actions"`
	}
	raw := diagnosticCLI(t, l.home, 1, append(args, "--json")...)
	if json.Unmarshal([]byte(raw), &response) != nil || len(response.Next) != 1 || response.Next[0].Operation != "swtele.impact" {
		t.Fatal(raw)
	}
	next := response.Next[0].Arguments
	if next["batch"] != batch || next["vlan"] != float64(10) || next["detail"] != true || next["device-key"] == nil || next["target"] != nil {
		t.Fatal(next)
	}
	var doc workflow.ExposureReport
	l.run(t, 1, &doc, args...)
	if doc.Maintenance == nil || doc.Maintenance.Verdict != "unknown" || doc.Maintenance.ServiceVerified || doc.Maintenance.Object != "port" {
		t.Fatal(doc)
	}
	for _, extra := range [][]string{{"--depth", "2"}, {"--compare", batch}, {"--vlan", "0"}, {"--vlan", "4095"}} {
		diagnosticCLI(t, l.home, ExitUsage, append(args, extra...)...)
	}
	for _, args := range [][]string{{"impact", "edge", "--detail"}, {"impact", "edge", "--vlan", "10"}, {"impact", "edge", "--maintenance", "--port", "GE*"}} {
		diagnosticCLI(t, l.home, ExitUsage, args...)
	}
}

func TestMaintenanceCLIKeyOnly(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	d := counterSwitch(time.Now().UTC().Add(-time.Minute), 0)
	d.Identity.Name = "PRIVATE_NAME"
	batch := l.save(t, d)
	key := swtele.ObservationKey(d.Identity)
	raw := diagnosticCLI(t, l.home, 1, "impact", "--batch", batch, "--device-key", key, "--maintenance", "--detail", "--json")
	if !strings.Contains(raw, key) || strings.Contains(raw, "192.0.2.") || strings.Contains(raw, "PRIVATE_NAME") || !strings.Contains(raw, "gateway_unverified") {
		t.Fatal(raw)
	}
}

func TestReadHintAndEmptyPlan(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	var out, log bytes.Buffer
	e := Env{Home: l.home, Stdout: &out, Stderr: &log, Suite: true}
	if code := Run(t.Context(), []string{"devices", "--json"}, e); code != 1 {
		t.Fatalf("exit %d: %s %s", code, &out, &log)
	}
	var doc struct {
		Actions []struct{ Command, Effect string } `json:"next_actions"`
	}
	if json.Unmarshal(out.Bytes(), &doc) != nil || len(doc.Actions) != 1 || doc.Actions[0].Effect != "read" || doc.Actions[0].Command != "netops swtele collect --all --dry-run" {
		t.Fatal(out.String())
	}
	out.Reset()
	if code := Run(t.Context(), []string{"collect", "--all", "--dry-run", "--json"}, e); code != 0 || !strings.Contains(out.String(), `"empty_reason":"inventory_empty"`) {
		t.Fatalf("exit %d: %s %s", code, &out, &log)
	}
}
