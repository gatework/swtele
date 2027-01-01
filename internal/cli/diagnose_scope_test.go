package cli

import (
	"bytes"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/diagnosis"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/path"
)

func TestDiagnosticScopePreservesRouteBranches(t *testing.T) {
	t.Parallel()
	at := time.Unix(10, 0)
	a := swtele.New(device.Device{Name: "edge", Mgmt: netip.MustParseAddr("192.0.2.1")}, at)
	b := swtele.New(device.Device{Name: "edge", Mgmt: netip.MustParseAddr("192.0.2.2")}, at)
	middle := netip.MustParseAddr("192.0.2.3")
	via := swtele.NextHop{Action: "via", Interface: "Ethernet8", Address: netip.MustParseAddr("203.0.113.3")}
	route := path.RouteBranch{
		Steps: []path.RouteStep{{
			Device: "transit", Mgmt: middle, VRF: "red", Lookup: netip.MustParseAddr("198.51.100.2"),
			Prefix: netip.MustParsePrefix("198.51.100.0/24"), ObservedAt: at,
			NextHop: via,
		}},
		Stop:      path.RouteStop{Device: "edge", Mgmt: b.Identity.Mgmt, VRF: "blue", Reason: "到达目的网关的直连接口"},
		Delivered: true,
	}
	trace := path.Result{Status: path.Found,
		FromBranches: []path.Branch{{Hops: []path.Hop{{Device: a, Name: a.Name(), In: "GE1/0/1", Out: "Vlan10"}}}},
		ToBranches:   []path.Branch{{Hops: []path.Hop{{Device: b, Name: b.Name(), In: "Vlan20", Out: "GE1/0/2"}}}},
		Routes:       []path.RouteBranch{route},
	}
	d := diagnosticSnapshot{scope: map[string][]string{}}
	d.traceScope(trace)
	if !slices.Equal(d.scope["192.0.2.1"], []string{"GE1/0/1", "Vlan10"}) ||
		!slices.Equal(d.scope["192.0.2.2"], []string{"Vlan20", "GE1/0/2"}) ||
		!slices.Equal(d.scope["192.0.2.3"], []string{"Ethernet8"}) {
		t.Fatalf("missing ports in routed diagnosis: %v", d.scope)
	}
	var text bytes.Buffer
	app := app{env: Env{Stdout: &text}}
	app.printDiagnosis(d.result, true)
	for _, field := range []string{"三层路径", "源端 1", "目的端 1", "transit red", "198.51.100.0/24"} {
		if !strings.Contains(text.String(), field) || strings.Contains(text.String(), "0 跳") {
			t.Fatalf("route display missing %q: %s", field, text.String())
		}
	}
	trace.Routes = append(trace.Routes, route)
	trace.Status = path.Partial
	d = diagnosticSnapshot{scope: map[string][]string{}}
	d.traceScope(trace)
	if len(d.scope) != 0 || len(d.result.Path.Routes) != 2 || len(d.result.Gaps) == 0 {
		t.Fatalf("ambiguous branches changed collection scope or lost evidence: %+v", d)
	}
}

func TestDiagnosticNextStepIsPinnedAndUnambiguous(t *testing.T) {
	t.Parallel()
	l, batch := diagnosticLedger(t)
	args := []string{"diag", "edge", "--port", "GE1/0/1", "--symptom", "loss", "--batch", batch, "--offline"}
	body := diagnosticCLI(t, l.home, 1, args...)
	if strings.Count(body, "下一步 ") != 1 || !strings.Contains(body, "--batch "+batch) || strings.Contains(body, "--collect") {
		t.Fatalf("unbounded primary action: %s", body)
	}
	if body := diagnosticCLI(t, l.home, 1, append(args, "--detail")...); strings.Count(body, "下一步 ") < 2 {
		t.Fatalf("missing detailed follow-ups: %s", body)
	}
	var out bytes.Buffer
	a := app{env: Env{Stdout: &out, Suite: true}, envFile: "network.env"}
	if cmd := a.diagnosticCommand(nil, batch, "locate", "192.0.2.1"); !strings.HasPrefix(cmd, "netops swtele locate ") || !strings.Contains(cmd, "--env-file network.env") {
		t.Fatalf("suite or environment lost: %s", cmd)
	}
	d := diagnosticSnapshot{ambiguous: true}
	d.result.Locations = []diagnosticEnd{{Confidence: locate.Ambiguous, Candidates: []diagnosis.Subject{{Device: "edge", Mgmt: "192.0.2.1", Port: "GE1/0/1"}}}}
	d.result.Commands, d.result.Actions = a.diagnosticCommands(nil, &d, diagnosticOptions{})
	a.printDiagnosis(d.result, false)
	if !strings.Contains(out.String(), "候选 edge 192.0.2.1 GE1/0/1") || strings.Contains(out.String(), "下一步") || len(d.result.Actions) != 0 {
		t.Fatalf("ambiguous follow-up: %s", out.String())
	}
}

func TestDiagnosticDeviceAmbiguityKeepsSelection(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	at := time.Unix(200, 0)
	a, b, hidden := counterSwitch(at, 1), counterSwitch(at, 2), counterSwitch(at, 3)
	a.Identity.Site, b.Identity.Site, hidden.Identity.Site = "east", "east", "west"
	b.Identity.Mgmt, hidden.Identity.Mgmt = netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.3")
	batch := l.save(t, hidden, b, a)
	args := []string{"diag", "edge", "--site", "east", "--batch", batch}
	text := diagnosticCLI(t, l.home, 1, args...)
	if strings.Count(text, "候选 edge") != 2 || !strings.Contains(text, "192.0.2.1") || !strings.Contains(text, "192.0.2.2") ||
		strings.Contains(text, "192.0.2.3") || strings.Contains(text, "下一步") || strings.Contains(text, "--vrf") {
		t.Fatalf("incorrectly scoped candidates: %s", text)
	}
	var r diagnosticResult
	l.run(t, 1, &r, args...)
	if len(r.Locations) != 1 || len(r.Locations[0].Candidates) != 2 || len(r.Commands) != 2 || len(r.Actions) != 2 || len(r.Checks) != 0 {
		t.Fatalf("ambiguous device inspected: %+v", r)
	}
	for i, action := range r.Actions {
		host := r.Locations[0].Candidates[i].Mgmt
		if action.Operation != "swtele.diagnose" || action.Arguments["device"] != true || action.Arguments["target"] != host ||
			action.Arguments["batch"] != batch || action.Arguments["site"] != "east" || !strings.Contains(text, "限定范围 "+r.Commands[i]) {
			t.Fatalf("missing exact candidate retry: %s %+v", text, action)
		}
	}
}

func TestDiagnosticVLANChoicesRetainScope(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	at := time.Unix(200, 0)
	d := counterSwitch(at, 1)
	d.Identity.Site = "east"
	for _, dim := range []evidence.Dimension{swtele.DimNeighbors, swtele.DimMAC, swtele.DimARP} {
		d.Observe(dim, evidence.StatusComplete)
		d.Collect(dim, at)
	}
	for _, vlan := range []int{20, 10} {
		mac := swtele.MAC{2, 0, 0, 0, 0, byte(vlan)}
		d.L2.MACs = append(d.L2.MACs, swtele.MACEntry{MAC: mac, VLAN: vlan, Kind: swtele.MACDynamic, Port: "GE1/0/1"})
		d.L3.ARP = append(d.L3.ARP, swtele.ARPEntry{IP: netip.MustParseAddr("192.0.2.10"), VLAN: vlan, VRF: "blue", MAC: mac})
	}
	batch := l.save(t, d)
	args := []string{"192.0.2.10", "--site", "east", "--vrf", "blue", "--batch", batch, "--select", "site=east", "--offline"}
	var r diagnosticResult
	l.run(t, ExitError, &r, args...)
	if len(r.Actions) != 2 || len(r.Commands) != 2 || len(r.Checks) != 0 {
		t.Fatalf("missing scope choices or inspected ambiguous binding: %+v", r)
	}
	for i, action := range r.Actions {
		p := action.Arguments
		vlan := (i + 1) * 10
		if action.Operation != "swtele.diagnose" || p["site"] != "east" || p["vrf"] != "blue" || p["batch"] != batch || p["vlan"] != float64(vlan) || p["target"] != "192.0.2.10" {
			t.Fatalf("lost scope %v", p)
		}
		for _, part := range []string{"--vlan " + strconv.Itoa(vlan), "--select site=east", "--offline", "--batch " + batch} {
			if !strings.Contains(r.Commands[i], part) || strings.Contains(r.Commands[i], "--collect") {
				t.Fatalf("bad retry: %s", r.Commands[i])
			}
		}
		var narrowed diagnosticResult
		l.run(t, ExitError, &narrowed, strings.Fields(r.Commands[i])[1:]...)
		if len(narrowed.Locations) != 1 || narrowed.Locations[0].Confidence == locate.Ambiguous {
			t.Fatalf("retry failed to narrow scope: %+v", narrowed.Locations)
		}
	}
}

func TestDiagnosticSameScopeDoesNotInventChoice(t *testing.T) {
	t.Parallel()
	var loc located
	loc.Bindings = []locate.Binding{{Site: "east", VRF: "blue", VLAN: 10}, {Site: "east", VRF: "blue", VLAN: 10}}
	d := diagnosticSnapshot{}
	if got := d.narrowerScopes(loc, locationFilter{}); len(got) != 0 {
		t.Fatal(got)
	}
}

func TestDiagnosticRetryPreservesChosenScope(t *testing.T) {
	t.Parallel()
	current := locationFilter{scope: "prod", site: "east", vrf: "red"}
	var l located
	l.Bindings = []locate.Binding{{Site: "east", VRF: "red", VLAN: 10}, {Site: "east", VRF: "red", VLAN: 20}}
	d := diagnosticSnapshot{}
	for _, f := range d.narrowerScopes(l, locationFilter{scope: "prod"}) {
		if f.site != "" || f.vrf != "" || f.scope != "prod" {
			t.Fatalf("reporter overrides catalog scope: %+v", f)
		}
	}
	filters := d.narrowerScopes(l, current)
	if len(filters) != 2 {
		t.Fatal(filters)
	}
	for _, f := range filters {
		args, p := choiceArgs("192.0.2.10", f, diagnosticOptions{})
		if p["scope"] != "prod" || p["site"] != "east" || p["vrf"] != "red" || !strings.Contains(strings.Join(args, " "), "--scope prod") {
			t.Fatalf("caller scope lost %v %v", args, p)
		}
	}
}

func TestSameScopeARPConflictOffersOnePinnedLookup(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	d := counterSwitch(time.Unix(200, 0), 1)
	d.Identity.Site = "east"
	for _, dim := range []evidence.Dimension{swtele.DimNeighbors, swtele.DimMAC, swtele.DimARP} {
		d.Observe(dim, evidence.StatusComplete)
		d.Collect(dim, d.Observed)
	}
	for _, n := range []byte{2, 1} {
		mac := swtele.MAC{2, 0, 0, 0, 0, n}
		d.L2.MACs = append(d.L2.MACs, swtele.MACEntry{MAC: mac, VLAN: 10, Kind: swtele.MACDynamic, Port: "GE1/0/1"})
		d.L3.ARP = append(d.L3.ARP, swtele.ARPEntry{IP: netip.MustParseAddr("192.0.2.10"), VLAN: 10, VRF: "blue", MAC: mac})
	}
	d.L3.ARP = append(d.L3.ARP, d.L3.ARP[1])
	batch := l.save(t, d)
	args := []string{"192.0.2.10", "--select", "site=east", "--offline", "--vrf", "blue"}
	var r diagnosticResult
	l.run(t, ExitError, &r, args...)
	if len(r.Actions) != 1 || len(r.Commands) != 1 || len(r.Checks) > 0 || r.Locations[0].Attachment != nil || r.Locations[0].Confidence != locate.Ambiguous {
		t.Fatalf("expected one read without choosing an owner: %+v", r)
	}
	next := r.Actions[0]
	p := next.Arguments
	if next.Operation != "swtele.locate" || p["batch"] != batch || p["site"] != "east" || p["vrf"] != "blue" || p["vlan"] != float64(10) || p["why"] != true || p["select"] == nil || p["target"] != nil {
		t.Fatal(next)
	}
	targets, ok := p["targets"].([]any)
	if !ok || len(targets) != 2 || targets[0] != "02:00:00:00:00:01" || targets[1] != "02:00:00:00:00:02" {
		t.Fatal(next)
	}
	body := diagnosticCLI(t, l.home, ExitError, args...)
	if strings.Count(body, "下一步 ") != 1 || strings.Contains(body, "--collect") || strings.Contains(body, "消歧") || !strings.Contains(body, "下一步 "+r.Commands[0]) || !strings.Contains(body, "--offline") || !strings.Contains(body, "--select site=east") {
		t.Fatal(body)
	}
	var rows []located
	l.run(t, 0, &rows, strings.Fields(r.Commands[0])[1:]...)
	if len(rows) != 2 || rows[0].Query != targets[0] || rows[1].Query != targets[1] {
		t.Fatalf("unexpected lookup: %+v", rows)
	}
}

func TestConfirmedEndpointFirstReadIsItsPort(t *testing.T) {
	t.Parallel()
	l, batch := diagnosticLedger(t)
	for _, target := range []string{"192.0.2.10", "02:00:00:00:00:01"} {
		args := []string{target, "--offline", "--batch", batch}
		var result diagnosticResult
		l.run(t, ExitError, &result, args...)
		if len(result.Actions) < 2 || result.Actions[0].Operation != "swtele.port" || result.Actions[1].Operation != "swtele.locate" {
			t.Fatalf("expected port then location evidence for %s: %+v", target, result.Actions)
		}
		step := result.Actions[0].Arguments
		if step["batch"] != batch || step["port"] != "GE1/0/1" || step["select"].([]any)[0] != "ip=192.0.2.1" {
			t.Fatal(step)
		}
		body := diagnosticCLI(t, l.home, ExitError, args...)
		if strings.Count(body, "下一步 ") != 1 || !strings.Contains(body, "下一步 "+result.Commands[0]) || !strings.Contains(body, "自动诊断") {
			t.Fatal(body)
		}
		port := diagnosticCLI(t, l.home, 0, strings.Fields(result.Commands[0])[1:]...)
		if !strings.Contains(port, "GE1/0/1") || strings.Contains(port, "--collect") {
			t.Fatal(port)
		}
	}
}
