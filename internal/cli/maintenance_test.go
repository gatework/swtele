package cli

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
)

func TestMaintenanceCLI(t *testing.T) {
	t.Parallel()
	l, batch := diagnosticLedger(t)
	args := []string{"impact", "edge", "--port", "GE1/0/1", "--maintenance", "--batch", batch, "--vlan", "10"}
	var out, log bytes.Buffer
	env := Env{Home: l.home, Stdout: &out, Stderr: &log, Suite: true}
	if code := Run(t.Context(), args, env); code != 1 {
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

func TestMaintenanceShortAndLegacy(t *testing.T) {
	t.Parallel()
	l, batch := diagnosticLedger(t)
	var base json.RawMessage
	for _, args := range [][]string{
		{"maintenance", "edge", "GE1/0/1"},
		{"impact", "edge", "GE1/0/1", "--maintenance"},
		{"impact", "edge", "--port", "GE1/0/1", "--maintenance"},
	} {
		raw := diagnosticCLI(t, l.home, 1, append(args, "--batch", batch, "--json")...)
		var doc struct {
			Operation, Status string
			Result            json.RawMessage
		}
		if json.Unmarshal([]byte(raw), &doc) != nil || doc.Operation != "swtele.impact" || doc.Status != "partial" || (base != nil && !bytes.Equal(base, doc.Result)) {
			t.Fatal(raw)
		}
		base = doc.Result
	}
	for _, args := range [][]string{
		{"maintenance", "edge", "GE1/0/1", "--port", "GE1/0/2"},
		{"maintenance", "edge", "--each-member"},
		{"maintenance", "edge", "GE1/0/1", "--each-member"},
		{"maintenance", "edge", "*"},
		{"impact", "edge", "Po1", "--each-member"},
	} {
		diagnosticCLI(t, l.home, ExitUsage, args...)
	}
	var downstream workflow.ExposureReport
	l.run(t, 0, &downstream, "impact", "edge", "GE1/0/1")
	if downstream.Maintenance != nil {
		t.Fatal("changed downstream query")
	}
}

func TestMaintenanceMemberFollowUp(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	d := counterSwitch(time.Now().UTC().Add(-time.Minute), 0)
	d.Identity.Name = "PRIVATE_NAME"
	for _, dim := range []evidence.Dimension{swtele.DimAggregates, swtele.DimNeighbors, swtele.DimMAC} {
		d.Observe(dim, evidence.StatusComplete)
		d.Collect(dim, d.Observed)
	}
	group := swtele.Aggregate{Name: "Po1", MinLinks: swtele.Some(1)}
	for _, port := range []string{"GE1/0/2", "GE1/0/1"} {
		i := d.Interfaces.Ensure(port)
		i.Kind, i.Oper, i.Admin, i.Aggregate = swtele.KindPhysical, swtele.StateUp, swtele.StateUp, group.Name
		group.Members = append(group.Members, swtele.AggMember{Port: port, Selected: true})
	}
	d.Aggregates = []swtele.Aggregate{group}
	batch := l.save(t, d)
	args := []string{"maintenance", "--device-key", swtele.ObservationKey(d.Identity), "--batch", batch, "--port", "Po1", "--each-member", "--vlan", "10", "--limit", "1"}
	for i := range 2 {
		raw := diagnosticCLI(t, l.home, 1, append(args, "--offset", strconv.Itoa(i), "--json")...)
		var doc struct {
			Result workflow.ExposureReport
			Next   []workflow.Action `json:"next_actions"`
		}
		if strings.Contains(raw, "PRIVATE_NAME") || strings.Contains(raw, "192.0.2.") || json.Unmarshal([]byte(raw), &doc) != nil || len(doc.Next) != 1 || doc.Result.Maintenance == nil || len(doc.Result.Maintenance.MemberScenarios) != 1 {
			t.Fatal(raw)
		}
		next := doc.Next[0].Arguments
		if next["batch"] != batch || next["vlan"] != float64(10) || next["maintenance"] != true || next["detail"] != true || next["target"] != nil {
			t.Fatal(next)
		}
		if i == 0 && (next["each-member"] != true || next["offset"] != float64(1)) || i == 1 && (next["each-member"] != nil || next["port"] != doc.Result.Maintenance.MemberScenarios[0].Port || next["offset"] != nil) {
			t.Fatal(next)
		}
	}
	text := diagnosticCLI(t, l.home, 1, args...)
	if !strings.Contains(text, "逐根推演") || !strings.Contains(text, "下一步 swtele maintenance") || strings.Count(text, "下一步") != 1 || strings.Contains(text, "PRIVATE_NAME") {
		t.Fatal(text)
	}
}

func TestImpactAmbiguityNeverWithdrawsAnArbitraryDevice(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	d := counterSwitch(time.Now().UTC(), 0)
	other := counterSwitch(d.Observed, 1)
	d.Identity.Site, other.Identity.Site = "east", "west"
	other.Identity.Mgmt = netip.MustParseAddr("192.0.2.2")
	batch := l.save(t, d, other)
	for _, name := range []string{"maintenance", "impact"} {
		text := diagnosticCLI(t, l.home, 1, name, "edge", "GE1/0/1")
		if !strings.Contains(text, "east") || !strings.Contains(text, "west") || strings.Count(text, "--batch "+batch) != 2 || strings.Count(text, "--device-key") != 2 || strings.Contains(text, "新增失联") {
			t.Fatal(text)
		}
		var r workflow.ExposureReport
		l.run(t, 1, &r, name, "edge", "GE1/0/1")
		if len(r.Candidates) != 2 || r.Maintenance != nil || len(r.Items) > 0 || r.DeviceKey != "" {
			t.Fatal(r)
		}
		var exact workflow.ExposureReport
		l.run(t, 1, &exact, name, "edge", "GE1/0/1", "--device-key", r.Candidates[1].DeviceKey, "--batch", batch)
		if exact.DeviceKey != swtele.ObservationKey(other.Identity) || len(exact.Candidates) > 0 {
			t.Fatal(exact)
		}
	}
}

func TestMaintenanceMissingObject(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	d := counterSwitch(time.Now().UTC().Add(-time.Minute), 0)
	d.Identity.Name = "LAB-EDGE"
	batch := l.save(t, d)
	for _, tc := range []struct{ port, gap, follow string }{
		{"Po999", "聚合活动成员", "redundancy"},
		{"GE1/0/18", "物理端口", "dependencies"},
	} {
		args := []string{"maintenance", "LAB-EDGE", tc.port, "--batch", batch}
		if tc.port == "Po999" {
			args = append(args, "--each-member")
		}
		out := diagnosticCLI(t, l.home, 1, args...)
		_, cmd, found := strings.Cut(out, "下一步 swtele ")
		if !found || !strings.HasPrefix(cmd, tc.follow+" ") || !strings.Contains(cmd, "--batch "+batch) ||
			!strings.Contains(cmd, "--device-key "+swtele.ObservationKey(d.Identity)) || strings.Contains(cmd, "--port") ||
			!strings.Contains(out, tc.gap) || !strings.Contains(out, "业务连通性未验证") {
			t.Errorf("missing scoped read: %s", out)
		}
		for _, zero := range []string{"下游 0", "逐根推演 0", "失联 0", "待核 0", "学习 0"} {
			if strings.Contains(out, zero) {
				t.Errorf("unverified count %q in %s", zero, out)
				break
			}
		}
	}
}
