package workflow

import (
	"net/netip"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/topology"
)

func networkNode(id byte, role string) *swtele.Device {
	at := time.Unix(10000, 0).UTC()
	d := swtele.New(device.Device{Mgmt: netip.AddrFrom4([4]byte{192, 0, 2, id}), Role: role, Name: "switch" + strconv.Itoa(int(id))}, at)
	for _, dim := range []evidence.Dimension{swtele.DimInterfaces, swtele.DimNeighbors, swtele.DimAggregates, swtele.DimStack, swtele.DimMAC} {
		d.Observe(dim, evidence.StatusComplete)
		d.Collect(dim, at)
	}
	return d
}

func networkCable(a *swtele.Device, local string, b *swtele.Device, remote string) {
	a.Interfaces.Ensure(local).Kind = swtele.KindPhysical
	b.Interfaces.Ensure(remote).Kind = swtele.KindPhysical
	a.Neighbors = append(a.Neighbors, swtele.Neighbor{LocalPort: local, System: b.Name(), Port: remote, Protocol: "lldp"})
	b.Neighbors = append(b.Neighbors, swtele.Neighbor{LocalPort: remote, System: a.Name(), Port: local, Protocol: "lldp"})
}

func networkView(nodes ...*swtele.Device) *View {
	m := ledger.Manifest{Batch: "example", ObservationSkew: time.Minute}
	for _, d := range nodes {
		m.Devices = append(m.Devices, d.Identity.Mgmt.String())
	}
	l := ledger.New(m.Batch, nodes[0].Observed, nodes)
	return &View{Ledger: l, Manifest: m, Graph: topology.Build(l)}
}

func TestDependenciesDirectionAndCycles(t *testing.T) {
	t.Parallel()
	root, dist, edge := networkNode(1, "core"), networkNode(2, "distribution"), networkNode(3, "access")
	networkCable(root, "GE1/0/1", dist, "GE1/0/2")
	networkCable(dist, "GE1/0/3", edge, "GE1/0/4")
	networkCable(edge, "GE1/0/5", root, "GE1/0/6")
	v := networkView(dist, edge, root)
	links := v.Dependencies(root, "", 3, "both")
	if links.ResultStatus() != "ok" || len(links.Items) != 3 || links.Items[2].Depth != 2 {
		t.Fatalf("unexpected cycle: %+v", links)
	}
	path := v.Dependencies(edge, "GigabitEthernet1/0/4", 2, "upstream")
	if path.ResultStatus() != "ok" || len(path.Items) != 2 || path.Items[1].To.Mgmt != root.Identity.Mgmt.String() ||
		path.Items[1].From.DeviceKey != swtele.ObservationKey(dist.Identity) || path.Items[0].Direction != "upstream" {
		t.Fatalf("unexpected upstream path: %+v", path)
	}
	if p := v.Dependencies(root, "GE1/0/1", 1, "downstream"); len(p.Items) != 1 || p.Items[0].To.Mgmt != dist.Identity.Mgmt.String() {
		t.Fatal(p)
	}
	if p := v.Dependencies(edge, "GE1/0/4", 2, "downstream"); p.ResultStatus() != "ok" || len(p.Items) != 0 {
		t.Fatal(p)
	}
	if p := v.Dependencies(root, "GE1/0/1", 3, "both"); len(p.Items) != 2 {
		t.Fatalf("a cycle exposed a different root port: %+v", p)
	}
	if p := v.Dependencies(edge, "", 4, "both"); p.ResultStatus() != "partial" || len(p.Items) != 0 {
		t.Fatal(p)
	}
}

func TestDependenciesRejectUnverifiedLinks(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, gap string
		mutate    func(*swtele.Device)
	}{
		{"one way", "neighbor_one_way", func(d *swtele.Device) { d.Neighbors = nil }},
		{"incomplete", "neighbors_incomplete", func(d *swtele.Device) { d.Observe(swtele.DimNeighbors, evidence.StatusPartial) }},
		{"missing time", "neighbor_time_incompatible", func(d *swtele.Device) { delete(d.Collected, swtele.DimNeighbors) }},
		{"stale", "neighbor_time_incompatible", func(d *swtele.Device) { d.Collect(swtele.DimNeighbors, d.Observed.Add(-2*time.Minute)) }},
		{"same role", "direction_unknown", func(d *swtele.Device) { d.Identity.Role = "core" }},
		{"unknown role", "direction_unknown", func(d *swtele.Device) { d.Identity.Role = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a, b := networkNode(1, "core"), networkNode(2, "access")
			networkCable(a, "GE1/0/1", b, "GE1/0/2")
			tc.mutate(b)
			r := networkView(a, b).Dependencies(a, "GE1/0/1", 1, "downstream")
			if len(r.Items) != 0 || r.ResultStatus() != "partial" || !slices.Contains(r.Gaps, tc.gap) {
				t.Fatal(r)
			}
		})
	}
}

func TestDependencyWindowBoundsWholeWalk(t *testing.T) {
	t.Parallel()
	root, dist, edge := networkNode(1, "core"), networkNode(2, "distribution"), networkNode(3, "access")
	networkCable(root, "GE1/0/1", dist, "GE1/0/2")
	networkCable(dist, "GE1/0/3", edge, "GE1/0/4")
	dist.Collect(swtele.DimNeighbors, dist.Observed.Add(-40*time.Second))
	edge.Collect(swtele.DimNeighbors, edge.Observed.Add(-80*time.Second))
	v := networkView(dist, edge, root)
	if r := v.Dependencies(root, "", 3, "downstream"); len(r.Items) != 1 || !slices.Contains(r.Gaps, "neighbor_time_incompatible") {
		t.Fatal(r)
	}
	v.Manifest.Failed = []string{dist.Identity.Mgmt.String()}
	if r := v.Dependencies(root, "", 1, "both"); len(r.Items) != 0 || r.ResultStatus() != "partial" {
		t.Fatal(r)
	}
}
