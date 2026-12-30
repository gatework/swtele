package priority_test

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/priority"
	"github.com/gatework/swtele/topology"
)

const port = "GE1/0/1"

func node(n byte, role string, at int64) *swtele.Device {
	d := swtele.New(device.Device{ID: fmt.Sprintf("node-%d", n), Name: fmt.Sprintf("sw-%d", n), Role: role, Site: "dc", Mgmt: netip.AddrFrom4([4]byte{192, 0, 2, n})}, time.Unix(at, 0))
	for _, dim := range []evidence.Dimension{swtele.DimInterfaces, swtele.DimNeighbors, swtele.DimAggregates} {
		d.Observe(dim, evidence.StatusComplete)
		d.Collect(dim, d.Observed)
	}
	physical(d, port, swtele.StateUp)
	return d
}

func physical(d *swtele.Device, name string, state swtele.State) *swtele.Interface {
	i := d.Interfaces.Ensure(name)
	i.Admin, i.Oper, i.Kind = swtele.StateUp, state, swtele.KindPhysical
	return i
}

func connect(a, b *swtele.Device, left, right string) {
	a.Neighbors = append(a.Neighbors, swtele.Neighbor{LocalPort: left, MgmtAddr: b.Identity.Mgmt, Port: right, Protocol: "lldp"})
	b.Neighbors = append(b.Neighbors, swtele.Neighbor{LocalPort: right, MgmtAddr: a.Identity.Mgmt, Port: left, Protocol: "lldp"})
}

func engine(opts priority.Options, p priority.Policy, devs ...*swtele.Device) *priority.Engine {
	opts.Ledger = ledger.New("current", devs[0].Observed, devs)
	var old *topology.Graph
	if opts.Prior != nil {
		old = topology.Build(opts.Prior)
	}
	return priority.New(p, topology.Build(opts.Ledger), old, opts)
}

func finding(d *swtele.Device, name string, rule assess.RuleID, severity assess.Severity) assess.Finding {
	s := assess.NewSubject("device", d.Name())
	if name != "" {
		s = s.Child("interface", name)
	}
	return assess.Finding{Rule: rule, Severity: severity, Category: assess.CategoryRuntime, Subject: s}
}

func TestPriorityOverrides(t *testing.T) {
	t.Parallel()
	p := priority.Policy{
		Roles: map[string]string{"core": "critical", "pop": "high"},
		Overrides: []priority.Override{
			{Match: priority.Match{Site: "dc"}, Importance: "low"},
			{Match: priority.Match{Device: "node-1"}, Importance: "normal"},
			{Match: priority.Match{Device: "sw-1", Port: "GigabitEthernet1/0/1"}, Importance: "critical", Service: "restricted"},
		},
	}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	d := node(1, "core", 1)
	e := priority.New(p, nil, nil)
	for _, tc := range []struct {
		device     *swtele.Device
		name, want string
	}{
		{d, port, "critical"},
		{d, "GE1/0/2", "normal"},
		{node(2, "core", 1), "", "low"},
	} {
		r := e.Evaluate(tc.device, finding(tc.device, tc.name, "health.cpu", assess.SeverityHigh))
		if r.Importance != tc.want || strings.Contains(fmt.Sprint(r.Reasons), "restricted") {
			t.Errorf("importance %s for %q: %+v", tc.want, tc.name, r)
		}
	}
	d = node(3, "pop", 1)
	d.Identity.Site = "other"
	if got := e.Evaluate(d, finding(d, "", "health.cpu", assess.SeverityHigh)); got.Importance != "high" {
		t.Fatal(got)
	}
	for _, bad := range []priority.Override{
		{Match: priority.Match{Device: "SW-1", Port: port}, Importance: "low"},
		{Match: priority.Match{Port: port}, Importance: "low"},
		{Match: priority.Match{Site: "*"}, Importance: "normal"},
		{Match: priority.Match{Device: "server"}, Importance: "unknown"},
	} {
		copyPolicy := p
		copyPolicy.Overrides = append(copyPolicy.Overrides, bad)
		if copyPolicy.Validate() == nil {
			t.Errorf("invalid override accepted: %+v", bad)
		}
	}
}

func TestRoleAndPurpose(t *testing.T) {
	t.Parallel()
	d, core := node(1, "core", 1), node(2, "spine", 1)
	connect(d, core, port, port)
	edge := physical(d, "GE1/0/2", swtele.StateDown)
	edge.Switching = &swtele.Switchport{Mode: swtele.ModeAccess}
	e := engine(priority.Options{}, priority.Policy{}, d, core)
	for _, tc := range []struct {
		name string
		rule assess.RuleID
		sev  assess.Severity
		want priority.Level
	}{
		{port, "flap.recent", assess.SeverityMedium, priority.P1},
		{edge.Name, "flap.logged", assess.SeverityHigh, priority.P3},
		{edge.Name, "flap.recent", assess.SeverityMedium, priority.P4},
		{port, "counters.error_growth", assess.SeverityHigh, priority.P1},
		{"", "stack.member_lost", assess.SeverityCritical, priority.P0},
	} {
		if r := e.Evaluate(d, finding(d, tc.name, tc.rule, tc.sev)); r.Priority != tc.want || r.Group != "" {
			t.Errorf("%s %s got %+v, want %s", tc.name, tc.rule, r, tc.want)
		}
	}
	if fs := e.Findings(d); len(fs) > 0 {
		t.Fatalf("office disconnect should not trigger an outage: %v", fs)
	}

	server := node(3, "access", 1)
	p := physical(server, port, swtele.StateDown)
	p.Switching = &swtele.Switchport{Mode: swtele.ModeAccess}
	policy := priority.Policy{Overrides: []priority.Override{{Match: priority.Match{Device: server.Identity.ID, Port: port}, Importance: "critical"}}}
	e = engine(priority.Options{}, policy, server)
	out := e.Findings(server)
	if len(out) != 1 || e.Evaluate(server, out[0]).Priority != priority.P1 {
		t.Fatalf("important server ignored: %v", out)
	}
	p.Admin = swtele.StateDown
	if fs := e.Findings(server); len(fs) != 0 {
		t.Errorf("administrative shutdown: %v", fs)
	}
	p.Admin = swtele.StateUp
	p.Oper = swtele.StateUp
	if !e.Recovered(server, out[0]) {
		t.Error("missing positive recovery")
	}
	p.Oper = swtele.StateUnknown
	if e.Recovered(server, out[0]) {
		t.Error("unknown state accepted as recovery")
	}
}

func TestUplinkPriorIdentityAndCoverage(t *testing.T) {
	t.Parallel()
	a, b := node(1, "access", 1), node(2, "distribution", 1)
	connect(a, b, port, port)
	opts := priority.Options{Prior: ledger.New("prior", a.Observed, []*swtele.Device{a, b}), MaxSkew: time.Minute}
	current, peer := node(1, "access", 100), node(2, "distribution", 100)
	physical(current, port, swtele.StateDown)
	physical(peer, port, swtele.StateDown)
	e := engine(opts, priority.Policy{}, current, peer)
	fs, other := e.Findings(current), e.Findings(peer)
	if len(fs) != 1 || len(other) != 1 {
		t.Fatalf("lost previous links: %v, %v", fs, other)
	}
	left, right := e.Evaluate(current, fs[0]), e.Evaluate(peer, other[0])
	if left.Priority != priority.P0 || !left.Critical || left.Group == "" || left.Group != right.Group ||
		!strings.Contains(strings.Join(left.Reasons, " "), a.Observed.Format(time.RFC3339)) {
		t.Fatalf("prior link not explained: %+v / %+v", left, right)
	}
	if right.Priority != priority.P1 {
		t.Errorf("distribution downlink misclassified as sole uplink: %v", right)
	}

	// A changed or excluded remote end invalidates the old uplink, but the
	// local UP-to-DOWN transition still has its own independent evidence.
	checkLocalOnly := func(e *priority.Engine) {
		t.Helper()
		fs := e.Findings(current)
		if len(fs) != 1 || e.Evaluate(current, fs[0]).Priority != priority.P3 || e.Evaluate(current, fs[0]).Group != "" {
			t.Errorf("expected local transition only: %v", fs)
		}
	}
	replaced := node(2, "distribution", 100)
	replaced.Identity.ID = "another-device"
	checkLocalOnly(engine(opts, priority.Policy{}, current, replaced))

	partial := ledger.Manifest{Devices: []string{current.Identity.Mgmt.String()}, Receipts: []cache.Receipt{{
		Device: current.Identity, Source: cache.SourceCollected,
		Dimensions: []cache.DimensionReceipt{{Dimension: swtele.DimInterfaces, Status: evidence.StatusPartial, Source: cache.SourceCollected}},
	}}}.Round()
	opts.Current = &partial
	if got := engine(opts, priority.Policy{}, current, peer).Findings(current); len(got) != 0 {
		t.Errorf("partial interface admitted: %v", got)
	}
	opts.Current = nil
	excluded := ledger.Manifest{Devices: []string{a.Identity.Mgmt.String()}}.Round()
	opts.Previous = &excluded
	checkLocalOnly(engine(opts, priority.Policy{}, current, peer))
}

func TestReciprocalLinkAndAlternatives(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"sole", "redundant", "shared", "oneway", "skew", "missing-neighbor"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			a, b, c := node(1, "core", 1), node(2, "core", 1), node(3, "core", 1)
			connect(a, b, port, port)
			physical(a, port, swtele.StateDown)
			physical(b, port, swtele.StateDown)
			switch scenario {
			case "redundant":
				physical(a, "GE1/0/2", swtele.StateUp)
				connect(a, c, "GE1/0/2", port)
			case "shared":
				connect(a, c, port, port)
			case "oneway":
				b.Neighbors = nil
			case "skew":
				b.Collected[swtele.DimNeighbors] = time.Unix(200, 0)
			case "missing-neighbor":
				b.Observe(swtele.DimNeighbors, evidence.StatusFailed)
			}
			policy := priority.Policy{Overrides: []priority.Override{{Match: priority.Match{Device: "node-1", Port: port}, Importance: "low"}}}
			e := engine(priority.Options{MaxSkew: time.Minute}, policy, a, b, c)
			fs := e.Findings(a)
			if scenario == "sole" && len(fs) != 1 {
				t.Fatalf("sole core link lost: %v", fs)
			}
			for _, f := range fs {
				r := e.Evaluate(a, f)
				if (r.Priority == priority.P0) != (scenario == "sole") {
					t.Errorf("unexpected urgency: %+v", r)
				}
				if r.Group != "" && scenario != "sole" && scenario != "redundant" {
					t.Errorf("unconfirmed link grouped: %+v", r)
				}
			}
		})
	}
}

func TestAggregateLossRequiresEveryMember(t *testing.T) {
	t.Parallel()
	const second = "GE1/0/2"
	for _, scenario := range []string{"degraded", "lost", "missing", "disabled", "inconsistent", "partial", "unselected"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			d := node(1, "access", 100)
			physical(d, port, swtele.StateDown)
			d.Aggregates = []swtele.Aggregate{{Name: "BAGG1", Members: []swtele.AggMember{
				{Port: port, Status: "U"}, {Port: second, Status: "U"},
			}}}
			if scenario != "missing" {
				physical(d, second, swtele.StateDown)
			}
			switch scenario {
			case "degraded":
				d.Interfaces.Get(second).Oper = swtele.StateUp
				d.Aggregates[0].Members[1].Selected = true
			case "unselected":
				d.Interfaces.Get(second).Oper = swtele.StateUp
			case "disabled":
				d.Interfaces.Get(second).Admin = swtele.StateDown
				d.Interfaces.Get(port).Admin = swtele.StateDown
			case "partial":
				d.Observe(swtele.DimAggregates, evidence.StatusPartial)
			case "inconsistent":
				i := d.Interfaces.Ensure("BAGG1")
				i.Kind, i.Oper = swtele.KindAggregate, swtele.StateUp
			}
			e := engine(priority.Options{}, priority.Policy{}, d)
			fs := e.Findings(d)
			wantLoss := scenario == "lost" || scenario == "unselected"
			primary, member := "", ""
			for _, f := range fs {
				r := e.Evaluate(d, f)
				if r.Priority == priority.P0 {
					if !r.Primary || !r.Critical || f.Rule != priority.AggregateDown {
						t.Errorf("invalid primary: %+v", r)
					}
					primary = r.Group
				} else {
					member = r.Group
					if r.Priority != priority.P1 {
						t.Errorf("invalid member: %+v", r)
					}
				}
			}
			if (primary != "") != wantLoss || primary != member || scenario == "degraded" && len(fs) != 1 || scenario == "disabled" && len(fs) != 0 {
				t.Errorf("unexpected aggregation %q/%q: %+v", primary, member, fs)
			}
			recovered := e.Recovered(d, finding(d, "BAGG1", priority.AggregateDown, assess.SeverityHigh))
			if recovered != (scenario == "degraded") {
				t.Errorf("aggregate availability %t", recovered)
			}
		})
	}
}

func BenchmarkPriorityStorm(b *testing.B) {
	for _, size := range []int{100, 500, 1000} {
		b.Run(fmt.Sprintf("devices_%d", size), func(b *testing.B) {
			// RFC 3849 documentation addresses keep larger fleets unique.
			var devices []*swtele.Device
			var inputs []assess.Finding
			for n := range size {
				d := node(1, "access", 1)
				d.Identity.Mgmt = netip.MustParseAddr(fmt.Sprintf("2001:db8::%x", n+1))
				d.Identity.ID = fmt.Sprintf("leaf-%d", n)
				for p := range 10 {
					name := fmt.Sprintf("GE1/0/%d", p+1)
					i := physical(d, name, swtele.StateUp)
					i.Switching = &swtele.Switchport{Mode: swtele.ModeAccess}
					inputs = append(inputs, finding(d, name, "flap.logged", assess.SeverityHigh))
				}
				devices = append(devices, d)
			}
			l := ledger.New("current", time.Unix(1, 0), devices)
			graph := topology.Build(l)
			b.ReportAllocs()
			for b.Loop() {
				e := priority.New(priority.Policy{}, graph, nil, priority.Options{Ledger: l})
				for i, f := range inputs {
					if r := e.Evaluate(devices[i/10], f); r.Priority != priority.P3 {
						b.Fatal(r)
					}
				}
			}
		})
	}
}

func TestPhysicalTransitionWithoutTopology(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		scenario, role string
		want           priority.Level
	}{
		{"core", "core", priority.P1},
		{"access", "access", priority.P3},
		{"unclassified", "", priority.P2},
		{"access-mode", "core", priority.P3},
		{"no prior", "core", ""},
		{"idle", "core", ""},
		{"prior shutdown", "core", ""},
		{"shutdown", "core", ""},
		{"replacement", "core", ""},
		{"reused observation", "core", ""},
		{"partial", "core", ""},
	} {
		t.Run(tc.scenario, func(t *testing.T) {
			t.Parallel()
			prev, d := node(1, tc.role, 1), node(1, tc.role, 2)
			physical(d, port, swtele.StateDown)
			switch tc.scenario {
			case "access-mode":
				d.Interfaces.Get(port).Switching = &swtele.Switchport{Mode: swtele.ModeAccess}
			case "idle":
				prev.Interfaces.Get(port).Oper = swtele.StateDown
			case "prior shutdown":
				prev.Interfaces.Get(port).Admin = swtele.StateDown
			case "shutdown":
				d.Interfaces.Get(port).Admin = swtele.StateDown
			case "replacement":
				prev.Identity.ID = "previous-device"
			case "reused observation":
				d.Collected[swtele.DimInterfaces] = prev.Observed
			case "partial":
				prev.Observe(swtele.DimInterfaces, evidence.StatusPartial)
			}
			var opts priority.Options
			if tc.scenario != "no prior" {
				opts.Prior = ledger.New("prior", prev.Observed, []*swtele.Device{prev})
			}
			e := engine(opts, priority.Policy{}, d)
			fs := e.Findings(d)
			if tc.want == "" {
				if len(fs) != 0 {
					t.Fatalf("unverified transition: %+v", fs)
				}
				return
			}
			if len(fs) != 1 || fs[0].Rule != priority.LinkDown {
				t.Fatalf("missing physical transition: %+v", fs)
			}
			if r := e.Evaluate(d, fs[0]); r.Priority != tc.want || r.Group != "" || r.Critical || !strings.Contains(r.Impact, "UP 变为 DOWN") {
				t.Errorf("physical transition: %+v, want %s", r, tc.want)
			}
		})
	}
}

func TestRestrictedOrIncompleteUplinks(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"selection", "excluded", "unknown role", "one way", "member", "remote still up", "stale remote"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			a, b, c := node(1, "access", 1), node(2, "core", 1), node(3, "core", 1)
			connect(a, b, port, port)
			physical(a, port, swtele.StateDown)
			physical(b, port, swtele.StateDown)
			opts := priority.Options{MaxSkew: time.Minute}
			devs := []*swtele.Device{a, b}
			want := priority.P1
			switch scenario {
			case "selection":
				opts.Restricted = true
			case "excluded":
				connect(a, c, "GE1/0/2", port)
			case "unknown role", "one way":
				connect(a, c, "GE1/0/2", port)
				devs = append(devs, c)
				if scenario == "unknown role" {
					c.Identity.Role = ""
				} else {
					c.Neighbors = nil
				}
			case "member":
				a.Interfaces.Get(port).Aggregate = "BAGG1"
				a.Observe(swtele.DimAggregates, evidence.StatusPartial)
			case "remote still up":
				b.Interfaces.Get(port).Oper = swtele.StateUp
				want = priority.P0
			case "stale remote":
				b.Collected[swtele.DimInterfaces] = time.Unix(200, 0)
				want = priority.P0
			}
			opts.Ledger = ledger.NewWithInventory("current", a.Observed, devs, []device.Device{a.Identity, b.Identity, c.Identity})
			e := priority.New(priority.Policy{}, topology.Build(opts.Ledger), nil, opts)
			fs := e.Findings(a)
			if len(fs) != 1 {
				t.Fatalf("missing interconnect: %v", fs)
			}
			if r := e.Evaluate(a, fs[0]); r.Priority != want || want == priority.P0 && r.Group != "" {
				t.Errorf("incomplete topology: %+v", r)
			}
		})
	}
}

func TestMultipleUplinkLossSeparateCables(t *testing.T) {
	t.Parallel()
	a, b, c := node(1, "access", 1), node(2, "core", 1), node(3, "core", 1)
	for name, peer := range map[string]*swtele.Device{port: b, "GE1/0/2": c} {
		connect(a, peer, name, port)
		physical(a, name, swtele.StateDown)
		physical(peer, port, swtele.StateDown)
	}
	e := engine(priority.Options{}, priority.Policy{}, a, b, c)
	groups := map[string]bool{}
	for _, f := range e.Findings(a) {
		r := e.Evaluate(a, f)
		if r.Priority != priority.P0 || !strings.Contains(r.Impact, "2 条上联") || r.Group == "" {
			t.Fatalf("lost uplink: %+v", r)
		}
		groups[r.Group] = true
	}
	if len(groups) != 2 {
		t.Errorf("independent cables merged: %+v", groups)
	}
}

func TestRoleOnlyFlapsAndRepurposedLink(t *testing.T) {
	t.Parallel()
	for role, level := range map[string]priority.Level{"access": priority.P2, "core": priority.P1} {
		d := node(1, role, 1)
		d.Observe(swtele.DimInterfaces, evidence.StatusPartial)
		e := engine(priority.Options{}, priority.Policy{}, d)
		if r := e.Evaluate(d, finding(d, port, "flap.logged", assess.SeverityHigh)); r.Priority != level || r.Critical {
			t.Errorf("unexpected role-only priority for %s: %+v", role, r)
		}
	}
	a, b := node(1, "core", 1), node(2, "core", 1)
	connect(a, b, port, port)
	opts := priority.Options{Prior: ledger.New("before", a.Observed, []*swtele.Device{a, b})}
	left, right := node(1, "core", 2), node(2, "core", 2)
	physical(left, port, swtele.StateDown).Switching = &swtele.Switchport{Mode: swtele.ModeAccess}
	physical(right, port, swtele.StateDown)
	e := engine(opts, priority.Policy{}, left, right)
	fs := e.Findings(left)
	if len(fs) != 1 {
		t.Fatalf("missing local observation: %v", fs)
	}
	if r := e.Evaluate(left, fs[0]); r.Priority != priority.P3 || r.Group != "" || r.Critical {
		t.Fatalf("reused port inherited a former cable: %+v", r)
	}
	fs = e.Findings(right)
	if len(fs) != 1 {
		t.Fatalf("lost local transition on the unchanged port: %+v", fs)
	}
	if r := e.Evaluate(right, fs[0]); r.Priority != priority.P1 || r.Group != "" || r.Critical {
		t.Fatalf("far end is no longer on the old cable: %+v", r)
	}
}

func TestAggregateCausalityAndConflicts(t *testing.T) {
	t.Parallel()
	const second = "GE1/0/2"
	d := node(1, "distribution", 1)
	physical(d, port, swtele.StateDown)
	physical(d, second, swtele.StateUp)
	d.Aggregates = []swtele.Aggregate{{Name: "BAGG1", Members: []swtele.AggMember{{Port: port, Status: "U"}, {Port: second, Status: "U"}}}}
	e := engine(priority.Options{}, priority.Policy{}, d)
	aggregate := e.Evaluate(d, finding(d, "BAGG1", priority.AggregateDown, assess.SeverityHigh))
	if aggregate.Group == "" || !aggregate.Primary {
		t.Fatalf("missing aggregate outage: %+v", aggregate)
	}
	for _, tc := range []struct {
		rule        assess.RuleID
		member, agg string
		inGroup     bool
	}{
		{"lag.member_unselected", second, "BAGG1", true},
		{"lag.member_unselected", second, "BAGG2", false},
		{"lag.member_unselected", port, "BAGG1", false},
		{"lag.lacp_state", second, "BAGG1", false},
		{"counters.error_growth", second, "BAGG1", false},
	} {
		f := finding(d, tc.member, tc.rule, assess.SeverityHigh)
		f.Fields = []evidence.Field{{Key: "aggregate", Value: tc.agg}}
		if r := e.Evaluate(d, f); (r.Group == aggregate.Group) != tc.inGroup || r.Primary || r.Critical {
			t.Errorf("unexpected dependency %+v: %+v", tc, r)
		}
	}
	d.Aggregates[0].Members[0].Selected = true
	e = engine(priority.Options{}, priority.Policy{}, d)
	for _, f := range e.Findings(d) {
		if f.Rule == priority.AggregateDown {
			t.Fatalf("selected member conflicts with physical DOWN: %+v", f)
		}
	}
}
