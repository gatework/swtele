package path_test

import (
	"slices"
	"testing"
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/catalog"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/path"
	"github.com/gatework/swtele/topology"
)

func TestPartialDeclaredPorts(t *testing.T) {
	t.Parallel()
	l := fleet()
	core, access := l.Device("core"), l.Device("a1")
	observed := func(a, b string, state topology.State) topology.Link {
		return topology.Link{A: topology.End{Device: core, Port: a}, B: topology.End{Device: access, Port: b}, State: state}
	}
	one := observed("XGE1/0/1", "XGE1/0/49", topology.OneWay)
	two := observed("XGE1/0/2", "XGE1/0/50", topology.OneWay)
	shared := observed("XGE1/0/1", "XGE1/0/49", topology.Shared)
	other := topology.Link{A: shared.A, B: topology.End{Device: l.Device("a2"), Port: "XGE1/0/49"}, State: topology.Shared}
	for _, tc := range []struct {
		name           string
		observations   []topology.Link
		accessPort     string
		corePort       string
		wantEvidence   []string
		wantCorePort   string
		wantAccessPort string
	}{
		{"known local port in reverse orientation", []topology.Link{one, two}, "XGE1/0/49", "", []string{"verified", "one_way"}, "XGE1/0/1", "XGE1/0/49"},
		{"declaration supplies missing observed port", []topology.Link{observed("", "XGE1/0/49", topology.OneWay)}, "XGE1/0/49", "XGE1/0/1", []string{"verified"}, "XGE1/0/1", "XGE1/0/49"},
		{"parallel ports ambiguous", []topology.Link{one, two}, "", "", []string{"one_way", "one_way", "manual_candidate"}, "", ""},
		{"shared medium with other peer", []topology.Link{shared, other}, "", "", []string{"shared", "shared", "manual_candidate"}, "", ""},
		{"different known peer port", []topology.Link{one}, "XGE1/0/49", "XGE1/0/2", []string{"conflict", "conflict"}, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := catalog.Snapshot{Links: []catalog.Link{{Kind: "physical", From: "a1", FromPort: tc.accessPort, To: "core", ToPort: tc.corePort}}}
			graph := path.BuildAccessMap(l, &topology.Graph{Links: tc.observations}, c, "", "", 0)
			var evidence []string
			relations := graph.Relations()
			for _, link := range relations {
				evidence = append(evidence, link.Evidence)
			}
			if !slices.Equal(evidence, tc.wantEvidence) {
				t.Fatalf("evidence %v, want %v", evidence, tc.wantEvidence)
			}
			if tc.wantEvidence[0] == "verified" {
				if got := relations[0]; got.From.Port != tc.wantCorePort || got.To.Port != tc.wantAccessPort {
					t.Fatalf("merged ports %+v", got)
				}
			} else if got := graph.Trace("a1", "core"); len(got.Branches) != 0 {
				t.Fatalf("unconfirmed declaration yielded a direct path: %+v", got)
			}
		})
	}
}

func TestDeclaredWiringAndConflicts(t *testing.T) {
	l := fleet()
	manual := catalog.Snapshot{Links: []catalog.Link{{Kind: "physical", From: "a1", FromPort: "XGE1/0/49", To: "core", ToPort: "XGE1/0/1"}}}
	g := path.BuildAccessMap(l, topology.Build(l), manual, "", "", 10)
	tree := g.Trace("a1", "core")
	if len(tree.Branches) != 1 || tree.Branches[0][0].Evidence != "verified" {
		t.Fatalf("corroboration %+v", tree)
	}
	manual.Links[0].To = "a2"
	g = path.BuildAccessMap(l, topology.Build(l), manual, "", "", 10)
	tree = g.Trace("a1", "core")
	if len(tree.Branches) > 0 || len(tree.Gaps) == 0 {
		t.Fatalf("conflict %+v", tree)
	}
	for _, s := range tree.Gaps {
		if s.Evidence != "conflict" {
			t.Fatalf("unmarked conflict: %+v", s)
		}
	}
	empty := ledger.New("", time.Time{}, nil)
	g = path.BuildAccessMap(empty, topology.Build(empty), catalog.Snapshot{Links: []catalog.Link{{Kind: "physical", From: "AP-1", To: "SW-1"}}}, "", "", 0)
	tree = g.Trace("AP-1", "SW-1")
	if len(tree.Branches) != 1 || tree.Branches[0][0].Evidence != "manual" {
		t.Fatalf("manual-only: %+v", tree)
	}
}

func TestAccessMapScopeAndPartialEvidence(t *testing.T) {
	t.Parallel()
	l := fleet()
	l.Device("core").Identity.Site = "hq"
	l.Device("a1").Identity.Site = "hq"
	l.Device("a2").Identity.Site = "branch"
	l.Device("a3").Identity.Site = "branch"
	g := topology.Build(l)
	c := catalog.Snapshot{Scopes: []catalog.Scope{{ID: "campus", Site: "hq"}, {ID: "cloud", Kind: "vpc"}}}
	filtered := path.BuildAccessMap(l, g, c, "", "campus", 10)
	if links := filtered.Relations(); len(links) != 1 {
		t.Fatalf("site scope leaked unrelated adjacencies: %+v", links)
	}
	if links := path.BuildAccessMap(l, g, c, "", "cloud", 0).Relations(); len(links) != 0 {
		t.Fatalf("unbound VPC gained physical neighbors: %+v", links)
	}
	if links := path.BuildAccessMap(l, g, c, "branch", "campus", 0).Relations(); len(links) != 0 {
		t.Fatalf("contradictory scope/site: %+v", links)
	}
	if links := path.BuildAccessMap(l, g, c, "", "absent", 0).Relations(); len(links) != 0 {
		t.Fatalf("unknown scope yielded links: %+v", links)
	}
	tree := filtered.Trace("a1", "typo")
	if tree.Reason == "" || len(tree.Partial) > 0 || len(tree.Targets) == 0 {
		t.Fatalf("missing target: %+v", tree)
	}
	if missing := filtered.Trace("a1", ""); missing.Reason == "" || len(missing.Partial) > 0 {
		t.Fatalf("missing core: %+v", missing)
	}
	c.Nodes = []catalog.Node{{ID: "unseen-core", Scope: "campus"}}
	filtered = path.BuildAccessMap(l, g, c, "", "campus", 10)
	tree = filtered.Trace("a1", "unseen-core")
	if len(tree.Branches) != 0 || len(tree.Partial) != 1 || len(tree.Partial[0]) != 1 || tree.Partial[0][0].Evidence != "confirmed" {
		t.Fatalf("partial observation: %+v", tree)
	}
	// A known chain must survive as contiguous hops when the intended core is missing.
	c.Nodes = append(c.Nodes, catalog.Node{ID: "sw", Mgmt: l.Device("core").Identity.Mgmt.String(), Scope: "campus"}, catalog.Node{ID: "distribution", Scope: "campus"})
	c.Links = []catalog.Link{{Kind: "physical", From: "sw", FromPort: "GE1/0/9", To: "distribution", ToPort: "Ethernet1"}}
	filtered = path.BuildAccessMap(l, g, c, "", "campus", 0)
	tree = filtered.Trace("a1", "unseen-core")
	if len(tree.Branches) != 0 || len(tree.Partial) != 1 || len(tree.Partial[0]) != 2 || tree.Partial[0][1].To.Node != "distribution" {
		t.Fatalf("partial chain: %+v", tree)
	}
}

func TestAccessMapGroupsProvenBundleMembers(t *testing.T) {
	t.Parallel()
	l := fleet()
	a, b := l.Device("core"), l.Device("a1")
	graph := &topology.Graph{}
	for _, name := range []string{"Ethernet7", "Ethernet8"} {
		graph.Links = append(graph.Links, topology.Link{A: topology.End{Device: a, Port: name}, B: topology.End{Device: b, Port: name}, State: topology.Confirmed})
	}
	for _, d := range []*swtele.Device{a, b} {
		bundle := swtele.Aggregate{Name: "Port-channel9"}
		for _, wire := range graph.Links {
			name := wire.A.Port
			d.Interfaces.Ensure(name).Aggregate = bundle.Name
			bundle.Members = append(bundle.Members, swtele.AggMember{Port: name, Selected: true})
		}
		d.Aggregates = append(d.Aggregates, bundle)
	}
	m := path.BuildAccessMap(l, graph, catalog.Snapshot{}, "", "", 0)
	tree := m.Trace("a1", "core")
	if len(m.Relations()) != 2 || len(tree.Branches) != 1 || len(tree.Branches[0]) != 1 || tree.Branches[0][0].From.Port != "Port-channel9" || len(tree.Branches[0][0].Members) != 2 {
		t.Fatalf("parallel bundle members: %+v", tree)
	}
}

func TestAccessMapRejectsAmbiguousAliases(t *testing.T) {
	t.Parallel()
	base := fleet()
	a, b := base.Device("a1"), base.Device("a2")
	a.Identity.Name, b.Identity.Name = "access", "access"
	a.Identity.ID, b.Identity.ID = "first", "second"
	l := ledger.New("", base.At, base.Devices())
	catalogData := catalog.Snapshot{Nodes: []catalog.Node{{ID: "manual", Name: "access"}, {ID: "other", Name: "first"}}}
	m := path.BuildAccessMap(l, topology.Build(l), catalogData, "", "", 10)
	for _, tree := range []path.AccessTree{m.Trace("access", "core"), m.Trace("core", "access")} {
		if len(tree.Branches) != 0 || tree.Reason == "" || !slices.Equal(tree.Targets, []string{"192.0.2.2", "192.0.2.3", "manual"}) {
			t.Fatalf("ambiguous name picked a node: %+v", tree)
		}
	}
	for _, id := range []string{"192.0.2.2", "first"} {
		if tree := m.Trace(id, "core"); tree.Start != "192.0.2.2" || len(tree.Branches) != 1 {
			t.Fatalf("stable identity lost: %+v", tree)
		}
	}
}
