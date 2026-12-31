package path_test

import (
	"testing"
	"time"

	"github.com/gatework/netops/v2/set"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/catalog"
	"github.com/gatework/swtele/path"
	"github.com/gatework/swtele/topology"
)

func TestTreeScopeIsLocalAndExplicit(t *testing.T) {
	t.Parallel()
	l := accessFleet()
	a := topology.End{Device: l.Device("a1"), Port: "XGE1/0/49"}
	b := topology.End{Device: l.Device("core"), Port: "XGE1/0/1"}
	tree := &a.Device.L2.STP
	*tree = swtele.STP{Mode: "mstp", Ports: []swtele.STPPort{
		{Port: a.Port, Instance: swtele.Some(0), State: "forwarding"},
		{Port: a.Port, Instance: swtele.Some(7), State: "discarding"},
	}}
	check := func(vlan int, want string) {
		t.Helper()
		if got := path.LinkCarriage(a, b, vlan); got != want {
			t.Fatalf("VLAN %d got %q want %q", vlan, got, want)
		}
	}
	check(10, "unknown")
	tree.Instances = []swtele.STPInstance{
		{ID: 0, VLANs: set.New(set.Range[int]{Min: 1, Max: 10})},
		{ID: 7, VLANs: set.New(set.Range[int]{Min: 20, Max: 20})},
	}
	check(10, "allowed")
	check(20, "blocked")
	tree.Instances[1].VLANs = set.New(set.Range[int]{Min: 10, Max: 20})
	check(10, "unknown")
	tree.Mode = "rapid-pvst"
	tree.Ports = []swtele.STPPort{{Port: a.Port, VLAN: swtele.Some(10), State: "forwarding"}, {Port: a.Port, VLAN: swtele.Some(20), State: "blocking"}}
	check(10, "allowed")
	check(20, "blocked")
	tree.Ports = append(tree.Ports, swtele.STPPort{Port: a.Port, VLAN: swtele.Some(10), State: "blocking"})
	check(10, "unknown")
}

func TestLineProtocolDownPreservesPhysicalPath(t *testing.T) {
	t.Parallel()
	l := accessFleet()
	a := topology.End{Device: l.Device("a1"), Port: "XGE1/0/49"}
	b := topology.End{Device: l.Device("core"), Port: "XGE1/0/1"}
	i := a.Device.Interfaces.Get(a.Port)
	i.Protocol = swtele.StateDown
	if !i.Up() || !i.ForwardingDown() || path.LinkCarriage(a, b, 10) != "blocked" {
		t.Fatal("line protocol failure not distinguished from carrier state")
	}
	m := path.BuildAccessMap(l, topology.Build(l), catalog.Snapshot{}, "", "", 10)
	p := m.Trace("a1", "core")
	if len(p.Branches) == 0 || p.Branches[0][0].Carriage != "blocked" || p.ResultStatus() == "ok" {
		t.Fatalf("physical link lost or trusted %+v", p)
	}
	i.Protocol = swtele.StateUp
	i.Switching.Passing = new(set.New(set.Range[int]{Min: 20, Max: 20}))
	if path.LinkCarriage(a, b, 10) != "blocked" || path.LinkCarriage(a, b, 20) != "allowed" {
		t.Fatal("passing set ignored")
	}
	i.Switching.Disabled = i.Switching.Passing
	if path.LinkCarriage(a, b, 20) != "blocked" {
		t.Fatal("err-disabled VLAN forwarded")
	}
}

func TestGroupEvidenceChecksMemberAndPartner(t *testing.T) {
	t.Parallel()
	l := accessFleet()
	a := topology.End{Device: l.Device("a1"), Port: "XGE1/0/49"}
	b := topology.End{Device: l.Device("core"), Port: "XGE1/0/1"}
	for _, end := range []topology.End{a, b} {
		port(end.Device, "Po1", trunk(10))
		end.Device.Interfaces.Get(end.Port).Aggregate = "Po1"
		end.Device.Aggregates = []swtele.Aggregate{{Name: "Po1", Mode: swtele.AggLACP, Status: "SU", Members: []swtele.AggMember{
			{Port: end.Port, Selected: true, Flags: "CDEF", PartnerFlags: "CDEF", LocalPort: "0x0a", PartnerPort: "10"},
		}}}
	}
	check := func(want string) {
		t.Helper()
		if got := path.LinkCarriage(a, b, 10); got != want {
			t.Fatalf("%q want %q", got, want)
		}
	}
	group := &b.Device.Aggregates[0]
	group.SystemID = "0x8000, 0200-0000-0011"
	m := &a.Device.Aggregates[0].Members[0]
	m.PartnerID = "32768,02:00:00:00:00:11"
	check("allowed")
	m.PartnerID = "32768,02:00:00:00:00:22"
	check("unknown")
	m.PartnerID = ""
	m.PartnerPort = "11"
	check("unknown")
	m.PartnerPort = ""
	group.Status = "SD"
	check("blocked")
	group.Status = "RU"
	check("blocked")
	group.Status = "SU"
	group.MinLinks = swtele.Some(2)
	group.Members = append(group.Members, swtele.AggMember{Port: "XGE1/0/8", Selected: true, Flags: "CDEF", PartnerFlags: "CDEF"})
	check("unknown")
	port(b.Device, "XGE1/0/8", nil)
	i := b.Device.Interfaces.Get("XGE1/0/8")
	i.Aggregate, i.Protocol = "Po1", swtele.StateDown
	check("blocked")
	i.Protocol = swtele.StateUp
	check("allowed")
}

func TestTreeClockBoundsBothEndsOfObservation(t *testing.T) {
	t.Parallel()
	for _, offset := range []time.Duration{0, -time.Hour, time.Hour} {
		l := accessFleet()
		d := l.Device("a1")
		d.L2.STP = swtele.STP{Mode: "mstp",
			Instances: []swtele.STPInstance{{ID: 0, VLANs: set.New(set.Range[int]{Min: 1, Max: 4094})}},
			Ports:     []swtele.STPPort{{Port: "XGE1/0/49", Instance: swtele.Some(0), State: "forwarding"}},
		}
		d.Collect(swtele.DimSTP, l.At.Add(offset))
		got := path.BuildAccessMapWithin(l, topology.Build(l), catalog.Snapshot{}, "", "", 10, time.Minute).Trace("a1", "core")
		want := "unknown"
		if offset == 0 {
			want = "allowed"
		}
		if len(got.Outcomes) != 1 || !got.Outcomes[0].Physical || got.Outcomes[0].Carriage != want {
			t.Fatalf("tree offset %s: %+v", offset, got)
		}
	}
}
