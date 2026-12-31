package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/capture"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/diagnosis"
	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
)

func diagnosticCLI(t *testing.T, home string, want int, args ...string) string {
	t.Helper()
	var stdout, stderr bytes.Buffer
	got := Run(t.Context(), args, Env{Home: home, Stdout: &stdout, Stderr: &stderr})
	if got != want {
		t.Fatalf("%v exit %d, want %d: %s %s", args, got, want, stdout.String(), stderr.String())
	}
	return stdout.String()
}

func diagnosticLedger(t *testing.T) (riskLedger, string) {
	t.Helper()
	l := newRiskLedger(t)
	at := time.Date(2026, 1, 1, 1, 0, 0, 0, time.UTC)
	l.save(t, counterSwitch(at, 0))
	d := counterSwitch(at.Add(time.Minute), 31)
	d.Identity.Site = "east"
	for _, dim := range []evidence.Dimension{swtele.DimNeighbors, swtele.DimAggregates, swtele.DimMAC, swtele.DimARP} {
		d.Observe(dim, evidence.StatusComplete)
		d.Collect(dim, d.Observed)
	}
	for n := range 2 {
		mac := swtele.MAC{2, 0, 0, 0, 0, byte(n + 1)}
		port := []string{"GE1/0/1", "GE1/0/2"}[n]
		p := d.Interfaces.Ensure(port)
		p.Kind, p.Admin, p.Oper = swtele.KindPhysical, swtele.StateUp, swtele.StateUp
		d.L2.MACs = append(d.L2.MACs, swtele.MACEntry{MAC: mac, VLAN: 10, Kind: swtele.MACDynamic, Port: port})
		d.L3.ARP = append(d.L3.ARP, swtele.ARPEntry{MAC: mac, VLAN: 10, IP: netip.AddrFrom4([4]byte{192, 0, 2, byte(n + 10)})})
	}
	return l, l.save(t, d)
}

func TestDiagnoseAliasesAndFollowups(t *testing.T) {
	t.Parallel()
	l, batch := diagnosticLedger(t)
	var result diagnosticResult
	args := []string{"diag", "edge", "--port", "GE1/0/1", "--symptom", "loss", "--batch", batch, "--offline", "--select", "ip=192.0.2.1", "--exclude", "site=west"}
	l.run(t, 1, &result, args...)
	if result.Batch != batch || len(result.Checks) == 0 || len(result.Issues) == 0 || result.Issues[0].Finding.Rule != "counters.error_growth" {
		t.Fatalf("incorrect device scope or evidence: %+v", result)
	}
	if len(result.Commands) < 2 {
		t.Fatal("missing diagnostic follow-ups")
	}
	for _, command := range result.Commands {
		if !strings.Contains(command, "--batch "+batch) || !strings.Contains(command, "--select ip=192.0.2.1") || !strings.Contains(command, "--exclude site=west") || strings.Contains(command, "--collect") {
			t.Fatalf("follow-up lost the caller's scope: %s", command)
		}
		diagnosticCLI(t, l.home, 0, strings.Fields(command)[1:]...)
	}
	text := diagnosticCLI(t, l.home, 1, "诊断", "192.0.2.1", "--device", "--port", "GE1/0/1", "--detail", "--offline")
	if !strings.Contains(text, "错包增长") || !strings.Contains(text, "CRC") || !strings.Contains(text, "反证") {
		t.Fatalf("unusable text diagnosis: %s", text)
	}
	latest, err := l.store.Latest(t.Context())
	if err != nil || latest != batch {
		t.Fatalf("read-only diagnosis published %s: %v", latest, err)
	}
}

func TestDiagnoseLocationPathAndUncertainty(t *testing.T) {
	t.Parallel()
	l, batch := diagnosticLedger(t)
	var result diagnosticResult
	l.run(t, 1, &result, "diagnose", "192.0.2.10", "--to", "02:00:00:00:00:02", "--site", "east", "--vlan", "10", "--offline")
	if result.Batch != batch || len(result.Locations) != 2 || result.Locations[0].Confidence != locate.Exact || result.Locations[1].Attachment == nil || result.Path == nil {
		t.Fatalf("incomplete endpoint diagnosis: %+v", result.Locations)
	}
	for _, command := range result.Commands {
		if strings.Contains(command, "locate") && (!strings.Contains(command, "--vlan 10") || !strings.Contains(command, "--site east")) {
			t.Fatal("lost endpoint constraints")
		}
		diagnosticCLI(t, l.home, 0, strings.Fields(command)[1:]...)
	}
	var unknown diagnosticResult
	l.run(t, 1, &unknown, "diag", "192.0.2.222", "--offline")
	if unknown.ResultStatus() != "partial" || len(unknown.Issues) != 0 || len(unknown.Locations) != 1 || unknown.Locations[0].Confidence != locate.Unknown || len(unknown.Gaps) == 0 {
		t.Fatal("an unresolved endpoint was attributed to a device")
	}
}

func TestDiagnoseRejectsInvalidCombinations(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	for _, args := range [][]string{
		{"edge", "--symptom", "unsupported"}, {"edge", "--collect", "--offline"}, {"edge", "--batch", "previous", "--collect"},
		{"edge", "--dry-run"}, {"edge", "--max-age", "1h"}, {"edge", "--collect", "--max-age", "0s"},
		{"edge", "--to", "192.0.2.1"}, {"edge", "--port", "GE*"}, {"edge", "--vlan", "1"},
		{"192.0.2.2", "--to", "invalid"}, {"192.0.2.2", "--port", "GE1", "--to", "192.0.2.1"},
	} {
		diagnosticCLI(t, home, 2, append([]string{"diag"}, args...)...)
	}
}

func diagnosticInventory(t *testing.T, l riskLedger) {
	t.Helper()
	config := filepath.Join(l.home, ".gatework")
	if err := os.MkdirAll(config, 0700); err != nil {
		t.Fatal(err)
	}
	inventory := "devices:\n  - {name: edge, mgmt: 192.0.2.1, site: east, platform: h3c}\n  - {name: core, mgmt: 192.0.2.2, site: west, platform: h3c}\n"
	for file, body := range map[string]string{"devices.yml": inventory, "swtele.yml": "inventory: devices.yml\n"} {
		if err := os.WriteFile(filepath.Join(config, file), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDiagnoseDryRunScopesAndNoCredentials(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	diagnosticInventory(t, l)
	var result diagnosticResult
	l.run(t, 0, &result, "diag", "edge", "--port", "GE1/0/1", "--symptom", "loss", "--collect", "--dry-run")
	if len(result.Stages) != 1 || len(result.Stages[0].Devices) != 1 || result.Stages[0].Devices[0].Mgmt != "192.0.2.1" || len(result.Stages[0].Devices[0].Commands) == 0 {
		t.Fatalf("wrong device preview: %+v", result.Stages)
	}
	if slices.Contains(result.Stages[0].Dimensions, swtele.DimConfig) || result.Review != nil {
		t.Fatal("runtime preview wrote data")
	}
	var endpoint diagnosticResult
	l.run(t, 0, &endpoint, "diag", "192.0.2.18", "--select", "site=east", "--collect", "--dry-run")
	if len(endpoint.Stages) != 2 || endpoint.Stages[0].Step != "locate" || endpoint.Stages[1].Status != "conditional" || endpoint.Stages[0].Devices[0].Mgmt != "192.0.2.1" {
		t.Fatalf("unresolved endpoint preview widened: %+v", endpoint.Stages)
	}
	for _, args := range [][]string{{"192.0.2.18"}, {"edge", "--select", "site=west"}, {"192.0.2.18", "--select", "name=*"}} {
		diagnosticCLI(t, l.home, 2, append([]string{"diag", "--collect", "--dry-run"}, args...)...)
	}
	if latest, err := l.store.Latest(t.Context()); err == nil || latest != "" {
		t.Fatal("dry run published a batch")
	}
}

func TestDiagnosticReviewNeedsNewComparableSamples(t *testing.T) {
	t.Parallel()
	before := &diagnosticSnapshot{scope: map[string][]string{"192.0.2.1": {"GE1/0/1"}}, result: diagnosticResult{Summary: "before", Report: diagnosis.Report{}}}
	after := *before
	after.result.Stages = []diagnosticStage{{Status: "reused"}}
	if diagnosticComparison(before, &after, false).Status != "reused" {
		t.Fatal("a cache hit became a recovery")
	}
	after.scope = map[string][]string{"192.0.2.1": {"GigabitEthernet1/0/1"}}
	if diagnosticComparison(before, &after, true).Status != "rechecked" {
		t.Fatal("an interface alias became a different endpoint")
	}
	after.scope = map[string][]string{"192.0.2.1": {"GE1/0/2"}}
	if diagnosticComparison(before, &after, true).Status != "target_changed" {
		t.Fatal("a moved endpoint became a recovery")
	}
}

type diagnosticRound struct {
	oneHostRound
	contacted      []netip.Addr
	rounds         [][]evidence.Dimension
	failInspection bool
}

func (*diagnosticRound) Dimensions(string) []evidence.Dimension {
	return []evidence.Dimension{swtele.DimInterfaces, swtele.DimNeighbors, swtele.DimMAC, swtele.DimCounters, swtele.DimCPU}
}

func (d *diagnosticRound) Refresh(ctx context.Context, hosts []netip.Addr, dims []evidence.Dimension, events workflow.CollectionEvents) (workflow.CollectResult, error) {
	d.contacted = append(d.contacted, hosts...)
	d.rounds = append(d.rounds, slices.Clone(dims))
	if d.failInspection && len(d.rounds) == 2 {
		return workflow.CollectResult{Devices: 1, Failed: []string{d.input.Host.String()}}, errors.New("private inspection failure")
	}
	input := d.input
	at := time.Now().UTC()
	input.Outputs = []capture.Output{
		{Command: "display interface", Raw: "GigabitEthernet1/0/1\nCurrent state: UP\nLine protocol state: UP\n Input: 7 input errors, 0 runts, 1 giants, 0 throttles\n  5 CRC, 0 frame, - overruns, 0 aborts\n", RecordedAt: at},
		{Command: "display lldp neighbor-information list", Raw: "Local Interface  Chassis ID       Port ID  System Name\n", RecordedAt: at},
	}
	if slices.Contains(dims, swtele.DimMAC) {
		input.Outputs = append(input.Outputs, capture.Output{Command: "display mac-address", Raw: "MAC Address      VLAN ID    State            Port/Nickname            Aging\n0200-0000-0001   10         Learned          GE1/0/1                  Y\n", RecordedAt: at})
	}
	if slices.Contains(dims, swtele.DimCPU) {
		input.Outputs = append(input.Outputs, d.input.Outputs[1])
	}
	fake := oneHostRound{source: d.source, input: input}
	return fake.Refresh(ctx, hosts, dims, events)
}

func diagnosticRunner(t *testing.T, l riskLedger, round *diagnosticRound) (*app, func(...string) diagnosticResult) {
	t.Helper()
	var out, diagnostics bytes.Buffer
	a := &app{env: Env{Home: l.home, Now: time.Now, Stdout: &out, Stderr: &diagnostics}}
	ctx := t.Context()
	r, err := a.load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r.App.Refresher = round
	run := func(args ...string) diagnosticResult {
		t.Helper()
		out.Reset()
		diagnostics.Reset()
		cmd := a.root() //nolint:contextcheck // ExecuteContext installs the test context on the command.
		a.invocation = ncli.Configure(cmd)
		cmd.SetArgs(append(args, "--json"))
		cmd.SetOut(&out)
		cmd.SetErr(&diagnostics)
		if err := cmd.ExecuteContext(ctx); err != nil {
			t.Fatalf("%s: %v %s", args, err, diagnostics.String())
		}
		var doc struct{ Result diagnosticResult }
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatalf("decode: %v: %s", err, out.String())
		}
		return doc.Result
	}
	return a, run
}

func TestDiagnoseCollectionRechecksBoundedEvidence(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	diagnosticInventory(t, l)
	round := &diagnosticRound{oneHostRound: refreshInputs(t, time.Now().UTC().Add(-3*time.Hour))}
	a, run := diagnosticRunner(t, l, round)
	if _, err := a.res.App.Build(t.Context(), round.source, nil, device.Selector{}, ledger.Manifest{}); err != nil {
		t.Fatal(err)
	}
	first := run("diag", "edge")
	if len(round.contacted) != 0 || len(first.Issues) == 0 {
		t.Fatal("default diagnosis contacted a device or lost existing findings")
	}
	fixed := run("diag", "edge", "--collect")
	if len(round.contacted) != 1 || fixed.Review == nil || fixed.Review.Status != "rechecked" || len(fixed.Review.Changes) == 0 || fixed.Review.Changes[0].Status != "cleared" {
		t.Fatalf("device recheck: %v %+v %+v", round.rounds, fixed.Review, fixed.Stages)
	}
	endpoint := run("diag", "02:00:00:00:00:01", "--select", "ip=192.0.2.1", "--collect")
	if len(endpoint.Stages) != 2 || endpoint.Review == nil || endpoint.Review.Status != "located" || len(endpoint.Locations) != 1 || endpoint.Locations[0].Attachment == nil || endpoint.Locations[0].Batch != endpoint.Stages[0].Batch || slices.Contains(endpoint.Stages[0].Dimensions, swtele.DimARP) {
		t.Fatalf("location and recheck: %v %+v %+v", round.rounds, endpoint.Locations, endpoint.Stages)
	}
	if len(round.contacted) != 3 || !slices.Contains(round.rounds[1], swtele.DimMAC) || slices.Contains(round.rounds[2], swtele.DimMAC) {
		t.Fatalf("scope changed: %v", round.rounds)
	}
	for _, addr := range round.contacted {
		if addr != round.input.Host {
			t.Fatalf("out-of-scope target %s", addr)
		}
	}
}

// Model an older import with a valid content digest but no command receipts.
// Reuse of this sample for an ordinary query is a compatibility behavior,
// while an explicit diagnostic collection must follow its strict preview.
func TestDiagnosticTriageDoesNotReuseReceiptlessImport(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	diagnosticInventory(t, l)
	var out, diagnostics bytes.Buffer
	a := &app{env: Env{Home: l.home, Now: time.Now, Stdout: &out, Stderr: &diagnostics}}
	ctx := t.Context()
	r, err := a.load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	round := refreshInputs(t, time.Now().UTC().Add(-time.Minute))
	built, err := r.App.Build(ctx, round.source, nil, device.Selector{}, ledger.Manifest{})
	if err != nil {
		t.Fatal(err)
	}
	r.App.Refresher = round
	base, err := r.App.CollectionBase(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	dev := base.Ledger.ByMgmt(round.input.Host)
	legacy, _, err := r.App.Refresh(ctx, base, workflow.RefreshRequest{Devices: []*swtele.Device{dev}, Dims: []evidence.Dimension{swtele.DimCPU}, MaxAge: time.Hour, Inventory: true})
	if err != nil || legacy.Batch != "" {
		t.Fatalf("legacy query did not reuse its imported model: %v", err)
	}
	args := []string{"risk", "--triage", "192.0.2.1", "--collect", "--rule", "health.cpu", "--max-age", "1h"}
	var plan bootstrap.CollectionPlan
	l.run(t, 0, &plan, append(args, "--dry-run")...)
	if len(plan.Devices) != 1 || !slices.Contains(plan.Devices[0].Pending, swtele.DimCPU) {
		t.Fatal("receiptless import was offered as a verified cache hit")
	}
	cmd := a.root()
	a.invocation = ncli.Configure(cmd)
	cmd.SetArgs(args)
	cmd.SetOut(&out)
	cmd.SetErr(&diagnostics)
	if err := cmd.ExecuteContext(ctx); err != nil {
		t.Fatal(err)
	}
	latest, err := r.App.Ledgers.Latest(ctx)
	if err != nil || latest == built.Manifest.Batch {
		t.Fatalf("preview requested CPU, execution kept old observation %q: %v %s", latest, err, diagnostics.String())
	}
}

func TestDiagnoseUnknownEndpointNeedsExplicitScope(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	diagnosticInventory(t, l)
	d := counterSwitch(time.Now().UTC(), 0)
	d.Identity.Platform, d.Identity.Site = "h3c", "east"
	for _, dim := range []evidence.Dimension{swtele.DimNeighbors, swtele.DimAggregates, swtele.DimMAC, swtele.DimARP} {
		d.Observe(dim, evidence.StatusComplete)
		d.Collect(dim, d.Observed)
	}
	mac := swtele.MAC{2, 0, 0, 0, 0, 1}
	d.L2.MACs = []swtele.MACEntry{{MAC: mac, VLAN: 10, Port: "GE1/0/1", Kind: swtele.MACDynamic}}
	d.L3.ARP = []swtele.ARPEntry{{MAC: swtele.MAC{2, 0, 0, 0, 0, 2}, VLAN: 10, IP: netip.MustParseAddr("192.0.2.22")}}
	l.save(t, d)
	var known diagnosticResult
	l.run(t, 1, &known, "diag", mac.String())
	if !slices.ContainsFunc(known.Commands, func(command string) bool { return strings.Contains(command, "--collect --dry-run") }) {
		t.Fatalf("missing a bounded preview for known MAC: %v", known.Commands)
	}
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"gateway_only", []string{"192.0.2.22"}},
		{"one_unknown", []string{mac.String(), "--to", "192.0.2.99"}},
		{"one_unknown_fleet", []string{mac.String(), "--to", "192.0.2.99", "--select", "ip=192.0.2.0/24"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			diagnosticCLI(t, l.home, 2, append([]string{"diag", "--collect", "--dry-run"}, tc.args...)...)
			var report diagnosticResult
			l.run(t, 1, &report, append([]string{"diag"}, tc.args...)...)
			if slices.ContainsFunc(report.Commands, func(cmd string) bool { return strings.Contains(cmd, "--collect") }) {
				t.Fatalf("suggested an unbounded query: %v", report.Commands)
			}
		})
	}
}

func TestDiagnoseRejectsWholeInventoryFromEndpointHints(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	diagnosticInventory(t, l)
	at := time.Now().UTC()
	endpoint := func(name, addr, site string, n byte) *swtele.Device {
		d := counterSwitch(at, 0)
		d.Identity = device.Device{Mgmt: netip.MustParseAddr(addr), Platform: "h3c", Name: name, Site: site}
		for _, dim := range []evidence.Dimension{swtele.DimNeighbors, swtele.DimAggregates, swtele.DimMAC} {
			d.Observe(dim, evidence.StatusComplete)
			d.Collect(dim, d.Observed)
		}
		d.L2.MACs = []swtele.MACEntry{{MAC: swtele.MAC{2, 0, 0, 0, 0, n}, VLAN: 10, Port: "GE1/0/1", Kind: swtele.MACDynamic}}
		return d
	}
	l.save(t, endpoint("edge", "192.0.2.1", "east", 1), endpoint("core", "192.0.2.2", "west", 2))
	diagnosticCLI(t, l.home, 2, "diag", "02:00:00:00:00:01", "--to", "02:00:00:00:00:02", "--collect", "--dry-run")
}

func TestDiagnoseManagedMACUsesVerifiedOwner(t *testing.T) {
	t.Parallel()
	const owner = "192.0.2.1"
	for _, tc := range []struct {
		name           string
		conflictingARP bool
	}{{"without_arp", false}, {"stale_arp_points_to_other_device", true}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			l := newRiskLedger(t)
			diagnosticInventory(t, l)
			at := time.Now().UTC()
			edge, core := counterSwitch(at, 0), counterSwitch(at, 0)
			edge.Identity.Platform, edge.Identity.Site = "h3c", "east"
			core.Identity = device.Device{Mgmt: netip.MustParseAddr("192.0.2.2"), Platform: "h3c", Name: "core", Site: "west"}
			mac := swtele.MAC{2, 0, 0, 0, 0, 17}
			edge.Interfaces.Get("GE1/0/1").MAC = mac
			if tc.conflictingARP {
				edge.Observe(swtele.DimARP, evidence.StatusComplete)
				edge.Collect(swtele.DimARP, at)
				edge.L3.ARP = []swtele.ARPEntry{{IP: core.Identity.Mgmt, MAC: mac, VLAN: 10}}
			}
			l.save(t, edge, core)
			var result diagnosticResult
			l.run(t, 1, &result, "diag", mac.String(), "--offline")
			if len(result.Locations) != 1 || result.Locations[0].Attachment == nil || result.Locations[0].Attachment.Mgmt != owner {
				t.Fatalf("MAC ownership lost: %+v", result.Locations)
			}
			var plan diagnosticResult
			l.run(t, 0, &plan, "diag", mac.String(), "--collect", "--dry-run")
			if len(plan.Stages) != 1 || len(plan.Stages[0].Devices) != 1 || plan.Stages[0].Devices[0].Mgmt != owner {
				t.Fatalf("would contact another device: %+v", plan.Stages)
			}
		})
	}
}

func TestDiagnoseStopsBeforeInspectingMovedEndpoint(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	diagnosticInventory(t, l)
	at := time.Now().UTC().Add(-3 * time.Hour)
	d := counterSwitch(at, 0)
	d.Identity.Platform, d.Identity.Site = "h3c", "east"
	for _, dim := range []evidence.Dimension{swtele.DimNeighbors, swtele.DimAggregates, swtele.DimMAC} {
		d.Observe(dim, evidence.StatusComplete)
		d.Collect(dim, d.Observed)
	}
	p := d.Interfaces.Ensure("GE1/0/2")
	p.Kind, p.Admin, p.Oper = swtele.KindPhysical, swtele.StateUp, swtele.StateUp
	mac := swtele.MAC{2, 0, 0, 0, 0, 1}
	d.L2.MACs = []swtele.MACEntry{{MAC: mac, VLAN: 10, Port: p.Name, Kind: swtele.MACDynamic}}
	batch := l.save(t, d)
	round := &diagnosticRound{oneHostRound: refreshInputs(t, at)}
	_, run := diagnosticRunner(t, l, round)
	got := run("diag", mac.String(), "--collect")
	if len(round.contacted) != 1 || len(got.Stages) != 1 || got.Stages[0].Step != "locate" || got.Batch == batch || got.Review == nil || got.Review.Status != "target_changed" || got.ResultStatus() != "partial" {
		t.Fatalf("new attachment was inspected under the old scope: contacts=%v review=%+v stages=%+v", round.contacted, got.Review, got.Stages)
	}
}

func TestDiagnosePreservesPublishedLocatorWhenInspectionFails(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	diagnosticInventory(t, l)
	at := time.Now().UTC().Add(-3 * time.Hour)
	round := &diagnosticRound{oneHostRound: refreshInputs(t, at), failInspection: true}
	a, run := diagnosticRunner(t, l, round)
	built, err := a.res.App.Build(t.Context(), round.source, nil, device.Selector{}, ledger.Manifest{})
	if err != nil {
		t.Fatal(err)
	}
	got := run("diag", "02:00:00:00:00:01", "--select", "ip=192.0.2.1", "--collect")
	latest, err := a.res.App.Ledgers.Latest(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	committed, ok := errors.AsType[*workflow.BatchCommittedError](a.readErr)
	if !ok || committed.Batch != latest || strings.Contains(a.readErr.Error(), "private inspection failure") {
		t.Fatalf("missing or unsafe failure diagnostic: %v", a.readErr)
	}
	if latest == built.Manifest.Batch || got.Batch != latest || len(got.Stages) != 2 || got.Stages[0].Batch != latest || got.Stages[1].Status != "failed" || got.Review == nil || got.Review.Status != "incomplete" || got.ResultStatus() != "partial" {
		t.Fatalf("lost committed observation after failed inspection: latest=%s, stages=%+v, review=%+v", latest, got.Stages, got.Review)
	}
}
