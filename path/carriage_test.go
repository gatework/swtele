package path_test

import (
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/set"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/catalog"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/path"
	"github.com/gatework/swtele/topology"
)

func accessFleet() *ledger.Ledger {
	l := fleet()
	for _, d := range l.Devices() {
		for _, dim := range []evidence.Dimension{swtele.DimInterfaces, swtele.DimSTP, swtele.DimNeighbors} {
			d.Observe(dim, evidence.StatusComplete)
			d.Collect(dim, d.Observed)
		}
	}
	return l
}

func TestLinkCarriageChecksDirection(t *testing.T) {
	t.Parallel()
	l := accessFleet()
	a := topology.End{Device: l.Device("a1"), Port: "XGE1/0/49"}
	b := topology.End{Device: l.Device("core"), Port: "XGE1/0/1"}
	left, right := trunk(10, 20, 30), trunk(10, 20, 30)
	a.Device.Interfaces.Get(a.Port).Switching, b.Device.Interfaces.Get(b.Port).Switching = left, right
	left.Mode, left.PVID = swtele.ModeHybrid, swtele.Some(10)
	left.Untagged = new(set.New(set.Range[int]{Min: 10, Max: 10}))
	right.PVID = swtele.Some(20)
	check := func(vlan int, ab, ba string) {
		t.Helper()
		if x, y := path.LinkCarriage(a, b, vlan), path.LinkCarriage(b, a, vlan); x != ab || y != ba {
			t.Fatalf("VLAN %d, A→B %s, B→A %s, want %s/%s", vlan, x, y, ab, ba)
		}
	}
	check(10, "blocked", "allowed")
	check(20, "allowed", "blocked")
	check(30, "allowed", "allowed")
	check(0, "unknown", "unknown")
	m := path.BuildAccessMap(l, topology.Build(l), catalog.Snapshot{}, "", "", 10)
	forward, reverse := m.Trace("a1", "core"), m.Trace("core", "a1")
	if forward.ResultStatus() != "partial" || reverse.ResultStatus() != "ok" ||
		forward.Branches[0][0].Carriage != "blocked" || reverse.Branches[0][0].Carriage != "allowed" ||
		forward.Outcomes[0].Carriage != "blocked" || reverse.Outcomes[0].Carriage != "allowed" {
		t.Fatalf("direction lost in physical traces: %+v / %+v", forward, reverse)
	}
	left.Untagged = nil
	check(10, "unknown", "allowed")
	left.Untagged = new(set.Set[int])
	check(10, "allowed", "allowed")
	left.Allowed = new(set.Set[int])
	check(10, "blocked", "blocked")
	left.Allowed = nil
	check(10, "unknown", "unknown")
}

func TestLinkCarriageChecksSpanningTreeInstance(t *testing.T) {
	t.Parallel()
	l := accessFleet()
	a := topology.End{Device: l.Device("a1"), Port: "XGE1/0/49"}
	b := topology.End{Device: l.Device("core"), Port: "XGE1/0/1"}
	for _, tc := range []struct {
		mode, state, want string
		down              bool
	}{
		{"rstp", "forwarding", "allowed", false},
		{"STP", "discarding", "blocked", false},
		{"MSTP", "forwarding", "unknown", false},
		{"MSTP", "discarding", "unknown", false},
		{"PVST", "blocking", "unknown", false},
		{"", "forwarding", "unknown", false},
		{"MSTP", "", "blocked", true},
	} {
		a.Device.L2.STP = swtele.STP{Enabled: swtele.Some(true), Mode: tc.mode, Ports: []swtele.STPPort{{Port: a.Port, State: tc.state, Down: tc.down}}}
		if got := path.LinkCarriage(a, b, 10); got != tc.want {
			t.Errorf("%s %s, down=%v: %s, want %s", tc.mode, tc.state, tc.down, got, tc.want)
		}
	}
}

func TestLinkCarriageUsesSelectedMemberAndLogicalVLAN(t *testing.T) {
	t.Parallel()
	l := accessFleet()
	a := topology.End{Device: l.Device("a1"), Port: "XGE1/0/49"}
	b := topology.End{Device: l.Device("core"), Port: "XGE1/0/1"}
	const logical = "Bridge-Aggregation1"
	a.Device.Interfaces.Get(a.Port).Aggregate = logical
	port(a.Device, logical, trunk(10))
	a.Device.Aggregates = []swtele.Aggregate{{Name: logical, Mode: swtele.AggLACP, Members: []swtele.AggMember{{Port: a.Port, Selected: true}}}}
	member := &a.Device.Aggregates[0].Members[0]
	if got := path.LinkCarriage(a, b, 10); got != "unknown" {
		t.Fatalf("unverified LACP %s", got)
	}
	member.Flags = "ACDE"
	if got := path.LinkCarriage(a, b, 10); got != "blocked" {
		t.Fatalf("not distributing %s", got)
	}
	member.Flags, member.PartnerFlags = "CDEF", "ACDEF"
	if got := path.LinkCarriage(a, b, 10); got != "allowed" {
		t.Fatalf("passive member %s", got)
	}
	if got := path.LinkCarriage(a, b, 20); got != "blocked" {
		t.Fatalf("member's allowed list overrode aggregate %s", got)
	}
	member.PartnerFlags = "ACDEFH"
	if got := path.LinkCarriage(a, b, 10); got != "blocked" {
		t.Fatalf("expired partner %s", got)
	}
}

func TestTerminalChecksCoverLocalAndRemotePaths(t *testing.T) {
	t.Parallel()
	l := accessFleet()
	a := l.Device("a1")
	b := l.Device("a2")
	port(a, "GE1/0/2", access(10))
	g := topology.Build(l)
	tr := path.New(l, g, locate.New(l, g, locate.Options{MaxSkew: time.Minute}))
	terminal := func(d *swtele.Device, port string) locate.Location {
		p := locate.Port{Device: d.Name(), Mgmt: d.Identity.Mgmt.String(), Interface: port, VLAN: 10, ObservedAt: l.At, RoleObservedAt: l.At}
		return locate.Location{Confidence: locate.Exact, Access: []locate.Port{p}}
	}
	src, dst := terminal(a, "GE1/0/1"), terminal(a, "GE1/0/2")
	requireGap := func(from, to locate.Location, reason string) {
		t.Helper()
		if r := tr.TraceLocations(from, to); r.Status != path.Partial || r.ResultStatus() != "partial" || !strings.Contains(r.Reason, reason) {
			t.Fatalf("wanted %s, got %+v", reason, r)
		}
	}
	if r := tr.TraceLocations(src, dst); r.ResultStatus() != "ok" || len(r.Hops) != 1 {
		t.Fatalf("verified local path: %+v", r)
	}
	a.L2.STP = swtele.STP{Mode: "rstp", Ports: []swtele.STPPort{{Port: "GE1/0/1", State: "forwarding"}, {Port: "GE1/0/2", State: "discarding"}}}
	requireGap(src, dst, "目的端 a1 GE1/0/2")
	requireGap(dst, src, "源端 a1 GE1/0/2")
	a.L2.STP = swtele.STP{}
	requireGap(src, dst, "生成树")
	a.L2.STP.Enabled = swtele.Some(false)
	a.Collected[swtele.DimSTP] = l.At.Add(2 * time.Minute)
	requireGap(src, dst, "窗口")
	a.Collected[swtele.DimSTP] = l.At
	a.Interfaces.Get("GE1/0/2").Oper = swtele.StateDown
	requireGap(src, dst, "未连通")
	dst = terminal(b, "GE1/0/1")
	b.Interfaces.Get("GE1/0/1").Switching = access(20)
	requireGap(src, dst, "PVID")
	b.Interfaces.Get("GE1/0/1").Switching = access(10)
	dst.Confidence = locate.Shared
	requireGap(src, dst, "非受管")
	dst = terminal(a, "GigabitEthernet1/0/1")
	requireGap(src, dst, "共用")
}

func TestAccessReportsEachCoreAndManualEvidence(t *testing.T) {
	t.Parallel()
	l := accessFleet()
	l.Device("core").Identity.Role = "core"
	other := l.Device("a3")
	other.Identity.Role, other.Neighbors = "core", nil
	l = ledger.New("dual", l.At, l.Devices())
	g := topology.Build(l)
	m := path.BuildAccessMap(l, g, catalog.Snapshot{}, "", "", 10)
	r := m.Trace("a1", "")
	if r.ResultStatus() != "partial" || len(r.Outcomes) != 2 || len(r.Branches) != 1 || len(r.Gaps) == 0 ||
		r.Outcomes[0].Carriage != "allowed" || r.Outcomes[1].Target != "192.0.2.4" || r.Outcomes[1].Physical || r.Outcomes[1].Reason == "" {
		t.Fatalf("missing second core concealed: %+v", r)
	}
	manual := catalog.Snapshot{Links: []catalog.Link{{Kind: "physical", From: "core", FromPort: "XGE1/0/3", To: "a3", ToPort: "XGE1/0/49"}}}
	r = path.BuildAccessMap(l, g, manual, "", "", 10).Trace("a1", "")
	if r.ResultStatus() != "partial" || len(r.Outcomes) != 2 || !r.Outcomes[1].Physical || r.Outcomes[1].Carriage != "unknown" {
		t.Fatalf("manual corroboration established forwarding: %+v", r)
	}
}

func TestAccessRequiresOneObservationWindowForAllSegments(t *testing.T) {
	t.Parallel()
	l := accessFleet()
	a, b := l.Device("a1"), l.Device("a2")
	a.Collected[swtele.DimInterfaces] = l.At.Add(-40 * time.Second)
	b.Collected[swtele.DimInterfaces] = l.At.Add(40 * time.Second)
	trace := func() path.AccessTree {
		return path.BuildAccessMapWithin(l, topology.Build(l), catalog.Snapshot{}, "", "", 10, time.Minute).Trace("a1", "a2")
	}
	tree := trace()
	if len(tree.Branches) != 1 || len(tree.Branches[0]) != 2 || tree.Branches[0][0].Carriage != "allowed" ||
		tree.Branches[0][1].Carriage != "allowed" || tree.ResultStatus() != "partial" || tree.Outcomes[0].Carriage != "unknown" {
		t.Fatalf("disjoint segment windows accepted or wiring lost: %+v", tree)
	}
	a.Collected[swtele.DimInterfaces] = l.At
	if got := trace(); got.ResultStatus() != "ok" {
		t.Fatalf("aligned path: %+v", got)
	}
	a.Coverage = a.Coverage.With(swtele.DimSTP, evidence.StatusPartial)
	if got := trace(); got.ResultStatus() != "partial" || !got.Outcomes[0].Physical {
		t.Fatalf("partial STP established a path or dropped cabling: %+v", got)
	}
}
