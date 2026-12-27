package workflow_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/topology"
)

func TestForDevicesRetainsFleetIdentityEvidence(t *testing.T) {
	t.Parallel()
	core := swtele.New(device.Device{Name: "core", Mgmt: netip.MustParseAddr("192.0.2.1")}, time.Time{})
	east := swtele.New(device.Device{Name: "edge.east", Mgmt: netip.MustParseAddr("192.0.2.2")}, time.Time{})
	west := device.Device{Name: "edge.west", Mgmt: netip.MustParseAddr("192.0.2.3")}
	core.Neighbors = []swtele.Neighbor{
		{Protocol: "lldp", LocalPort: "Eth1/1", System: "edge"},
		{Protocol: "lldp", LocalPort: "Eth1/2", System: "edge.west"},
		{Protocol: "lldp", LocalPort: "Eth1/3", System: "edge.east"},
		{Protocol: "lldp", LocalPort: "Eth1/4", System: "edge.east", MgmtAddr: west.Mgmt},
	}
	v := workflow.View{Ledger: ledger.New("x", time.Time{}, []*swtele.Device{core, east})}
	scoped := v.ForDevices([]*swtele.Device{core, east}, []device.Device{east.Identity, west})
	want := []topology.State{topology.Unmanaged, topology.Unobserved, topology.OneWay, topology.Unmanaged}
	if len(scoped.Graph.Links) != len(want) {
		t.Fatalf("found %d links", len(scoped.Graph.Links))
	}
	for i, link := range scoped.Graph.Links {
		if link.State != want[i] {
			t.Errorf("%s: %s, want %s", link.A.Port, link.State, want[i])
		}
	}
	if v.Ledger.Remote(core.Neighbors[0]) != east {
		t.Error("scope modified its parent's identities")
	}
}
