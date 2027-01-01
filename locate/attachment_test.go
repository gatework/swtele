package locate_test

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/topology"
)

func learnedEdge() *swtele.Device {
	d := sw("edge", "192.0.2.1", "0200.0000.0001")
	d.Observed = time.Unix(1700000000, 0)
	client := mac("0200.0000.0010")
	d.L3.ARP = []swtele.ARPEntry{{IP: netip.MustParseAddr("192.0.2.10"), MAC: client, VLAN: 10}}
	d.L2.MACs = []swtele.MACEntry{{Port: "Eth1/1", MAC: client, VLAN: 10, Kind: swtele.MACDynamic}}
	port(d, "Ethernet1/1", true).Admin = swtele.StateUp
	for _, dim := range []evidence.Dimension{swtele.DimARP, swtele.DimMAC, swtele.DimNeighbors, swtele.DimInterfaces} {
		d.Observe(dim, evidence.StatusComplete)
		d.Collect(dim, d.Observed)
	}
	return d
}

func TestRoleClockNeedsObservedConfig(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, basis string
		status      evidence.Status
		offset      time.Duration
		want        locate.Confidence
	}{
		{"file time", "file_mtime", evidence.StatusComplete, 0, locate.Candidate},
		{"partial config", "observed", evidence.StatusPartial, 0, locate.Candidate},
		{"different sample", "observed", evidence.StatusComplete, -time.Hour, locate.Candidate},
		{"observed mode", "observed", evidence.StatusComplete, 0, locate.Exact},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d := learnedEdge()
			d.Collect(swtele.DimNeighbors, d.Observed.Add(-time.Hour))
			d.Config = &swtele.DeviceConfig{At: d.Observed, TimeBasis: tc.basis,
				Ports: map[string]*swtele.PortConfig{"Ethernet1/1": {Mode: swtele.ModeAccess}}}
			d.Observe(swtele.DimConfig, tc.status)
			d.Collect(swtele.DimConfig, d.Observed.Add(tc.offset))
			l := ledger.New("clock", d.Observed, []*swtele.Device{d})
			x := locate.New(l, topology.Build(l), locate.Options{MaxSkew: time.Minute})
			got := x.Locate("192.0.2.10")
			if got.Confidence != tc.want || (len(x.Sightings()) == 1) != (tc.want == locate.Exact) {
				t.Fatalf("unverified role clock: got %s, want %s", got.Confidence, tc.want)
			}
		})
	}
}

func TestAggregateCannotProveBlockedAttachment(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, learned string
		edit          func(*swtele.Aggregate)
		reason        string
	}{
		{"active member", "Eth1/1", nil, ""},
		{"active group", "Po1", nil, ""},
		{"minimum links", "Po1", func(a *swtele.Aggregate) { a.Status = "SM" }, "聚合"},
		{"member below minimum", "Eth1/1", func(a *swtele.Aggregate) {
			a.MinLinks = swtele.Some(2)
			a.Members = append(a.Members, swtele.AggMember{Port: "Eth1/1", Selected: true})
		}, "聚合"},
		{"group down", "Eth1/1", func(a *swtele.Aggregate) { a.Status = "SD" }, "聚合"},
		{"routed group", "Po1", func(a *swtele.Aggregate) { a.Status = "RU" }, "三层"},
		{"no selected links", "Po1", func(a *swtele.Aggregate) { a.Members[0].Selected = false }, "聚合"},
		{"no synchronized links", "Po1", func(a *swtele.Aggregate) { a.Members[0].Flags = "AC" }, "聚合"},
		{"one selected link", "Po1", func(a *swtele.Aggregate) {
			a.Members = append(a.Members, swtele.AggMember{Port: "Ethernet1/2", Status: "s"})
		}, ""},
		{"member suspended", "Eth1/1", func(a *swtele.Aggregate) { a.Members[0].Selected = false }, "聚合"},
		{"partner expired", "Eth1/1", func(a *swtele.Aggregate) { a.Members[0].PartnerFlags = "CDEFH" }, "LACP"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d := learnedEdge()
			d.Interfaces.Get("Eth1/1").Aggregate = "Po1"
			port(d, "port-channel1", true).Kind = swtele.KindAggregate
			for _, name := range []string{"Eth1/1", "Po1"} {
				d.Interfaces.Get(name).Switching = &swtele.Switchport{Mode: swtele.ModeAccess}
			}
			d.Aggregates = []swtele.Aggregate{{Name: "port-channel1", Mode: swtele.AggLACP, Status: "SU",
				Members: []swtele.AggMember{{Port: "Ethernet1/1", Selected: true, Flags: "CDEF", PartnerFlags: "CDEF"}}}}
			d.L2.MACs[0].Port = tc.learned
			d.Observe(swtele.DimAggregates, evidence.StatusComplete)
			d.Collect(swtele.DimAggregates, d.Observed)
			if tc.edit != nil {
				tc.edit(&d.Aggregates[0])
			}
			l := ledger.New("bundle", d.Observed, []*swtele.Device{d})
			x := locate.New(l, topology.Build(l), locate.Options{MaxSkew: time.Minute})
			client := d.L2.MACs[0].MAC
			for _, got := range []locate.Location{x.Locate("192.0.2.10"), x.Locate(client.String()), x.Downstream(d, tc.learned, client, 10, d.Observed, time.Minute)} {
				if tc.reason == "" {
					if got.Confidence != locate.Exact {
						t.Fatalf("active attachment demoted: %+v", got)
					}
					continue
				}
				if got.Confidence != locate.Candidate || len(got.Access) != 0 || len(got.Candidates) != 1 || !strings.Contains(got.Candidates[0].Reason, tc.reason) {
					t.Fatalf("unverified aggregate promoted: got %s, candidates %+v", got.Confidence, got.Candidates)
				}
			}
			if tc.reason != "" && (len(x.Sightings()) > 0 || len(x.Observations()) != 1 || x.Observations()[0].Confidence != locate.Candidate) {
				t.Error("unverified aggregate recorded as a confirmed sighting")
			}
		})
	}
}

func TestParallelUplinksToOneSwitchStayTransit(t *testing.T) {
	t.Parallel()
	base := fleet()
	core, edge := base.Device("core"), base.Device("access")
	core.Observe(swtele.DimNeighbors, evidence.StatusComplete)
	core.Observe(swtele.DimAggregates, evidence.StatusComplete)
	core.Collect(swtele.DimAggregates, base.At)
	core.Neighbors = append(core.Neighbors, swtele.Neighbor{LocalPort: "Te1/0/2", System: edge.Name(), Port: "Te1/0/50"})
	edge.Neighbors = append(edge.Neighbors, swtele.Neighbor{LocalPort: "Te1/0/50", System: core.Name(), Port: "Te1/0/2"})
	core.Aggregates = []swtele.Aggregate{{Name: "Po1", Members: []swtele.AggMember{
		{Port: core.Neighbors[0].LocalPort, Selected: true}, {Port: "Te1/0/2", Selected: true},
	}}}
	core.L2.MACs[0].Port = "Po1"
	query := func() locate.Location {
		l := ledger.New("parallel", base.At, base.Devices())
		return locate.New(l, topology.Build(l), locate.Options{MaxSkew: time.Minute}).Locate("192.0.2.10")
	}
	got := query()
	if p, ok := got.Attachment(); !ok || p.Device != edge.Name() || len(got.Path) != 1 || got.Path[0].Neighbor != edge.Name() {
		t.Fatalf("two links to one managed device should not hide the edge: %+v", got)
	}
	core.Collected[swtele.DimAggregates] = base.At.Add(-time.Hour)
	if got := query(); got.Confidence != locate.Candidate {
		t.Fatal("stale membership collapsed different peer ports")
	}
	core.Collected[swtele.DimAggregates] = base.At
	edge.Neighbors = edge.Neighbors[:len(edge.Neighbors)-1]
	if got := query(); got.Confidence != locate.Candidate {
		t.Fatal("one-way link counted as a confirmed member")
	}
}

func TestSilentTrunkUsesTheActualEdgeClock(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name            string
		offset, through time.Duration
		want            locate.Confidence
	}{
		{"observed edge", 0, 0, locate.Exact},
		{"inherited edge", -time.Hour, -time.Hour, locate.Candidate},
		{"split samples", -40 * time.Second, 40 * time.Second, locate.Candidate},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d := learnedEdge()
			d.Interfaces.Get("Eth1/1").Switching = &swtele.Switchport{Mode: swtele.ModeTrunk}
			d.L2.STP.Ports = []swtele.STPPort{{Port: "Eth1/1", Edge: swtele.Some(true)}}
			d.Observe(swtele.DimSTP, evidence.StatusComplete)
			d.Collect(swtele.DimSTP, d.Observed.Add(tc.offset))
			d.Collect(swtele.DimSTP, d.Observed.Add(tc.through))
			l := ledger.New("silent", d.Observed, []*swtele.Device{d})
			x := locate.New(l, topology.Build(l), locate.Options{MaxSkew: time.Minute})
			got := x.Locate("192.0.2.10")
			if got.Confidence != tc.want {
				t.Fatalf("got %s, want %s", got.Confidence, tc.want)
			}
		})
	}
}
