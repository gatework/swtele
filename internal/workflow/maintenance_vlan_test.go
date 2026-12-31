package workflow

import (
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/set"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/topology"
)

func maintenanceAccess(d *swtele.Device, port string, vlan int) *swtele.Interface {
	p := d.Interfaces.Ensure(port)
	p.Kind, p.Oper, p.Admin = swtele.KindPhysical, swtele.StateUp, swtele.StateUp
	p.Switching = &swtele.Switchport{Mode: swtele.ModeAccess, PVID: swtele.Some(vlan)}
	return p
}

func TestMaintenanceVLANScope(t *testing.T) {
	t.Parallel()
	edge, core, second := networkNode(1, "access"), networkNode(2, "core"), networkNode(3, "access")
	networkCable(core, "GE1/0/1", edge, "GE1/0/1")
	networkCable(core, "GE1/0/2", second, "GE1/0/1")
	v, o := maintenanceFixture(edge, core, second)
	maintenanceAccess(second, "GE1/0/4", 20)
	allowed := set.New(set.Range[int]{Min: 20, Max: 20})
	core.Interfaces.Get("GE1/0/2").Switching.Allowed = &allowed
	core.L2.MACs = []swtele.MACEntry{
		{Port: "GE1/0/1", MAC: swtele.MAC{2, 0, 0, 0, 1, 1}, VLAN: 10},
		{Port: "GE1/0/1", MAC: swtele.MAC{2, 0, 0, 0, 1, 1}, VLAN: 10},
		{Port: "GE1/0/2", MAC: swtele.MAC{2, 0, 0, 0, 1, 2}, VLAN: 20},
	}
	o.VLAN = 10
	result, err := v.Maintenance(t.Context(), core, "", o)
	if err != nil || result.Devices != 1 || result.Ports != 1 || len(result.Items) != 1 || result.Items[0].DeviceKey != swtele.ObservationKey(edge.Identity) ||
		result.PotentialMACs == nil || *result.PotentialMACs != 1 {
		t.Fatalf("VLAN leaked unrelated devices or MACs: %+v %v", result, err)
	}
	for _, p := range result.Maintenance.Paths {
		if p.VLAN != 10 || p.Origin == swtele.ObservationKey(second.Identity) {
			t.Fatal("VLAN filtered only at display time", p)
		}
	}
}

func TestMaintenanceAttachmentScope(t *testing.T) {
	t.Parallel()
	edge, core := networkNode(1, "access"), networkNode(2, "core")
	networkCable(edge, "GE1/0/1", core, "GE1/0/1")
	v, o := maintenanceFixture(edge, core)
	maintenanceAccess(edge, "GE1/0/4", 20)
	maintenanceAccess(edge, "GE1/0/5", 10)
	down := maintenanceAccess(edge, "GE1/0/6", 40)
	down.Protocol = swtele.StateDown
	edge.L2.MACs = []swtele.MACEntry{{Port: "GE1/0/1", MAC: swtele.MAC{2, 0, 0, 0, 1, 1}, VLAN: 30}}
	m := simulate(t, v, edge, "GE1/0/24", o)
	if len(m.Paths) != 1 || m.Paths[0].VLAN != 10 || m.Paths[0].EdgePorts != 1 || m.Lost != 1 || m.Paths[0].After != "removed" {
		t.Fatalf("single access withdrawal included unrelated ports: %+v", m)
	}
	m = simulate(t, v, edge, "GE1/0/1", o)
	if len(m.Paths) != 2 || m.Paths[0].VLAN != 10 || m.Paths[0].EdgePorts != 2 || m.Paths[1].VLAN != 20 || m.Paths[1].EdgePorts != 1 {
		t.Fatalf("transit MAC or protocol-down access expanded scope: %+v", m)
	}
	o.VLAN = 20
	m = simulate(t, v, edge, "GE1/0/24", o)
	if len(m.Paths) != 0 || m.Lost != 0 || m.Verdict != "unknown" || !slices.Contains(m.Gaps, "vlan_mismatch") {
		t.Fatal("withdrawal borrowed another port's VLAN", m)
	}
}

func TestMaintenancePreservesKnownAndUnknown(t *testing.T) {
	t.Parallel()
	edge, core := networkNode(1, "access"), networkNode(2, "core")
	networkCable(edge, "GE1/0/1", core, "GE1/0/1")
	v, o := maintenanceFixture(edge, core)
	maintenanceAccess(edge, "GE1/0/2", 20)
	edge.Interfaces.Get("GE1/0/1").Protocol = swtele.StateDown
	m := simulate(t, v, edge, "GE1/0/1", o)
	if m.Preexisting != 1 || m.Unknown != 1 || m.Lost != 0 || m.Verdict != "unknown" || m.Paths[0].Before != "blocked" || m.Paths[1].Goal != "core_topology" {
		t.Fatalf("an existing blockage or unknown gateway was lost: %+v", m)
	}
}

func TestMaintenanceAccessAndAPTrunk(t *testing.T) {
	t.Parallel()
	edge, core := networkNode(1, "access"), networkNode(2, "core")
	networkCable(edge, "GE1/0/1", core, "GE1/0/1")
	const uplink = "GE1/0/3"
	edge.Interfaces.Ensure(uplink).Kind = swtele.KindPhysical
	edge.Neighbors = append(edge.Neighbors, swtele.Neighbor{LocalPort: uplink, Protocol: "lldp", System: "AP-2", Port: "eth0", Capabilities: []string{"bridge", "wlan access point"}})
	edge.L2.MACs = []swtele.MACEntry{
		{Port: uplink, VLAN: 20, MAC: swtele.MAC{2, 0, 0, 0, 0, 1}},
		{Port: uplink, VLAN: 20, MAC: swtele.MAC{2, 0, 0, 0, 0, 2}},
		{Port: "GE1/0/1", VLAN: 15, MAC: swtele.MAC{2, 0, 0, 0, 0, 3}},
	}
	v, o := maintenanceFixture(edge, core)
	if v.Graph.Role(edge, uplink) != topology.RoleInfra {
		t.Fatal("fixture must represent an AP advertising bridge capabilities")
	}
	m := simulate(t, v, edge, "GE1/0/1", o)
	if len(m.Paths) != 2 || m.Paths[0].VLAN != 10 || m.Paths[1].VLAN != 20 || m.Paths[1].EdgePorts != 1 || m.Lost != 1 {
		t.Fatalf("access PVID hid tagged AP clients or transit entries expanded scope: %+v", m)
	}
	if m = simulate(t, v, edge, uplink, o); len(m.Paths) != 1 || m.Paths[0].VLAN != 20 || !slices.Contains(m.Risks, "local_attachment_removed") {
		t.Fatalf("withdrawing AP uplink included unrelated access: %+v", m)
	}
	maintenanceAccess(edge, uplink, 20)
	if m = simulate(t, v, edge, uplink, o); len(m.Paths) != 1 || m.Paths[0].VLAN != 20 || !slices.Contains(m.Risks, "local_attachment_removed") {
		t.Fatalf("access-mode AP withdrawal included unrelated ports: %+v", m)
	}
	edge.Interfaces.Get(uplink).Switching.Mode = swtele.ModeTrunk
	edge.Observe(swtele.DimMAC, evidence.StatusPartial)
	if m = simulate(t, v, edge, "GE1/0/1", o); len(m.Paths) != 1 || m.Paths[0].VLAN != 10 || m.Lost != 1 {
		t.Fatal("incomplete MAC table contaminated independent PVID evidence", m)
	}
}

func TestMaintenanceStaleBranchDoesNotHideFreshLoss(t *testing.T) {
	t.Parallel()
	edge, core, stale := networkNode(1, "access"), networkNode(2, "core"), networkNode(3, "access")
	networkCable(core, "GE1/0/1", edge, "GE1/0/1")
	networkCable(core, "GE1/0/2", stale, "GE1/0/1")
	v, o := maintenanceFixture(edge, core, stale)
	maintenanceAccess(stale, "GE1/0/8", 20)
	stale.Collect(swtele.DimInterfaces, stale.Observed.Add(-2*time.Hour))
	m := simulate(t, v, core, "", o)
	if m.Lost == 0 || m.Unknown == 0 || m.Verdict != "loss" || !slices.Contains(m.Gaps, "stale_evidence") {
		t.Fatalf("unrelated stale branch hid a current, supported loss: %+v", m)
	}
}
