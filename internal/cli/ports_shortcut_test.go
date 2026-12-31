package cli

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/capacity"
)

func TestPortShortcutAndMaintenanceFollowUp(t *testing.T) {
	t.Parallel()
	l, batch := diagnosticLedger(t)
	body := diagnosticCLI(t, l.home, 0, "port", "edge", "GigabitEthernet1/0/1")
	_, cmd, ok := strings.Cut(body, "继续排查 → ")
	if !ok || !strings.HasPrefix(cmd, "swtele impact 192.0.2.1 --port GE1/0/1 --maintenance") ||
		!strings.Contains(cmd, "--batch "+batch) || !strings.Contains(cmd, "--device-key ") ||
		strings.Contains(body, "MTU") || !strings.Contains(body, "1 个 MAC") {
		t.Fatalf("missing concise, scoped follow-up: %s", body)
	}
	diagnosticCLI(t, l.home, ExitError, strings.Fields(cmd)[1:]...)
	for _, args := range [][]string{{"port", "edge", "GE1/0/1", "--detail"}, {"port", "edge", "--port", "GE1/0/1"}} {
		if text := diagnosticCLI(t, l.home, 0, args...); !strings.Contains(text, "MTU") || !strings.Contains(text, "192.0.2.10") {
			t.Fatalf("details lost: %s", text)
		}
	}
	filtered := diagnosticCLI(t, l.home, 0, "port", "edge", "GE1/0/1", "--select", "site=east")
	if !strings.Contains(filtered, "swtele diag ") || !strings.Contains(filtered, "--select site=east") || strings.Contains(filtered, "--maintenance") {
		t.Fatalf("follow-up widened scope: %s", filtered)
	}
	var selected []observedPort
	l.run(t, 0, &selected, "port", "192.0.2.1", "GE1/0/1", "--batch", batch)
	if len(selected) != 1 || selected[0].Port != "GE1/0/1" || selected[0].DeviceKey == "" {
		t.Fatalf("wrong row: %+v", selected)
	}
}

func TestPortShortcutRequiresExactIdentity(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	at := time.Unix(100, 0)
	a, b := counterSwitch(at, 1), counterSwitch(at, 2)
	b.Identity.Name, b.Identity.Mgmt = "edge-extra", netip.MustParseAddr("192.0.2.2")
	l.save(t, a, b)
	var rows []observedPort
	l.run(t, 0, &rows, "port", "edge", "GE1/0/1")
	if len(rows) != 1 || rows[0].Device != "edge" {
		t.Fatalf("substring selected another device: %+v", rows)
	}
	b.Identity.Name = "edge"
	a.Observed, b.Observed = at.Add(time.Minute), at.Add(time.Minute)
	batch := l.save(t, a, b)
	body := diagnosticCLI(t, l.home, ExitError, "edge", "GE1/0/1", "--detail")
	for _, ip := range []string{"192.0.2.1", "192.0.2.2"} {
		if !strings.Contains(body, "swtele port "+ip+" GE1/0/1 --detail --batch "+batch) {
			t.Fatal(body)
		}
	}
	raw := diagnosticCLI(t, l.home, ExitError, "port", "edge", "GE1/0/1", "--json")
	var doc struct {
		Status   string
		Result   []observedPort
		Evidence struct {
			Batch      string
			Candidates []struct{ Mgmt string }
		}
	}
	if json.Unmarshal([]byte(raw), &doc) != nil || doc.Status != "partial" || doc.Result == nil || len(doc.Result) != 0 || doc.Evidence.Batch != batch || len(doc.Evidence.Candidates) != 2 || doc.Evidence.Candidates[1].Mgmt != "192.0.2.2" {
		t.Fatal(raw)
	}
	for _, args := range [][]string{
		{"edge*", "GE1/0/1"}, {"edge", "GE1/0/*"}, {"192.0.2.1", "GE1/0/99"}, {"edge", "GE1/0/1", "--port", "GE1/0/2"},
	} {
		diagnosticCLI(t, l.home, ExitUsage, append([]string{"port"}, args...)...)
	}
}

func TestPortIdleAndCapacityAreReviewCandidates(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	d := counterSwitch(time.Unix(100, 0), 0)
	d.Observe(swtele.DimFlap, evidence.StatusComplete)
	d.Collect(swtele.DimFlap, d.Observed)
	for _, name := range []string{"GE1/0/1", "GE1/0/2", "GE1/0/3", "GE1/0/4", "GE1/0/5"} {
		i := d.Interfaces.Ensure(name)
		i.Kind, i.Admin, i.Oper = swtele.KindPhysical, swtele.StateUp, swtele.StateDown
		i.Flap.Since = swtele.Some(60 * 24 * time.Hour)
	}
	d.Interfaces.Get("GE1/0/2").Switching = &swtele.Switchport{Mode: swtele.ModeTrunk}
	d.Neighbors = []swtele.Neighbor{{LocalPort: "GE1/0/3", System: "remote", Port: "GE1/0/1"}}
	d.L2.MACs = []swtele.MACEntry{{MAC: swtele.MAC{2, 0, 0, 0, 0, 1}, Kind: swtele.MACDynamic, VLAN: 10, Port: "GE1/0/4"}}
	d.Stack = &swtele.Stack{Kind: swtele.StackIRF, Links: []swtele.StackLink{{Interface: "GE1/0/5"}}}
	l.save(t, d)
	var ports []observedPort
	l.run(t, 0, &ports, "port", "--idle", "30d")
	if len(ports) != 1 || ports[0].Port != "GE1/0/1" || ports[0].Idle == nil || !ports[0].Idle.ReviewRequired ||
		!slices.Contains(ports[0].Idle.Gaps, "neighbors") || !slices.Contains(ports[0].Idle.Gaps, "stp") {
		t.Fatalf("idle: %+v", ports)
	}
	var summaries []capacity.Summary
	l.run(t, 0, &summaries, "capacity")
	if len(summaries) != 1 || len(summaries[0].Idle) != 1 || summaries[0].Idle[0].Port != ports[0].Port ||
		!slices.Equal(summaries[0].Idle[0].Gaps, ports[0].Idle.Gaps) {
		t.Fatalf("inconsistent capacity: %+v", summaries)
	}
	for _, args := range [][]string{{"port", "--idle", "30d"}, {"capacity", "--detail"}} {
		text := diagnosticCLI(t, l.home, 0, args...)
		if !strings.Contains(text, "回收候选") || !strings.Contains(text, "业务预留") || !strings.Contains(text, "生成树") {
			t.Fatalf("unsafe recommendation: %s", text)
		}
	}
}
