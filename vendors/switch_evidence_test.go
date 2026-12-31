package vendors_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors"
)

func replaySwitch(t *testing.T, platform string, outputs ...capture.Output) *swtele.Device {
	t.Helper()
	for k := range outputs {
		outputs[k].RecordedAt = time.Unix(int64(k+1), 0)
	}
	d, err := vendors.Decode(t.Context(), device.Device{Platform: platform}, capture.Capture{Outputs: outputs}, vendors.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestAdditionalTablesAreReplayOnly(t *testing.T) {
	t.Parallel()
	for platform, commands := range map[string][]string{
		"comware": {"display stp brief", "display stp region-configuration"},
		"nxos":    {"show spanning-tree", "show spanning-tree mst configuration", "show interface trunk", "show lacp interface"},
		"ios":     {"show spanning-tree", "show spanning-tree mst configuration", "show interfaces trunk", "show lacp internal", "show lacp neighbor"},
	} {
		for _, cmd := range commands {
			dims := vendors.CommandDimensions(platform, cmd)
			if len(dims) != 1 || !vendors.ReplayCommand(platform, cmd, dims[0]) || slices.Contains(vendors.Profile(platform, true), cmd) {
				t.Errorf("%s %s is not replay-only", platform, cmd)
			}
		}
	}
}

func TestComwareOperationalMapAndPassing(t *testing.T) {
	t.Parallel()
	d := replaySwitch(t, "comware",
		capture.Output{Command: "display stp brief", Raw: `MST ID Port Role STP State Protection
0 GE1/0/1 DESI FORWARDING NONE
1 GE1/0/1 ALTE DISCARDING NONE
`},
		capture.Output{Command: "display stp region-configuration", Raw: `Oper Configuration
 Region name : edge
Instance VLANs Mapped
0 1 to 19
1 20 to 4094
`},
		capture.Output{Command: "display interface", Raw: `GigabitEthernet1/0/1
Current state: UP
Port link-type: Trunk
PVID: 1
 VLAN Passing: 10
 VLAN permitted: 10,20
`})
	st := d.L2.STP
	if !d.Coverage.Complete(swtele.DimSTP) || len(st.Instances) != 2 || len(st.Ports) != 2 || st.Ports[0].Instance != swtele.Some(0) || !st.Instances[1].VLANs.Contains(20) {
		t.Fatalf("missing tree %+v, issues %+v", st, d.Issues)
	}
	sw := d.Interfaces.Get("GE1/0/1").Switching
	if sw.Passing == nil || !sw.Passing.Contains(10) || sw.Passing.Contains(20) || !sw.Allowed.Contains(20) {
		t.Fatalf("passing and permitted merged: %+v", sw)
	}
	buf, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	var copyDev swtele.Device
	if err := json.Unmarshal(buf, &copyDev); err != nil || copyDev.L2.STP.Ports[0].Instance != swtele.Some(0) || !copyDev.L2.STP.Instances[1].VLANs.Contains(20) {
		t.Fatalf("MST0 lost on ledger round trip: %v", err)
	}
}

const treeHeader = `Interface Role Sts Cost Prio.Nbr Type
----- ---- --- ---- ---- ----
`

func TestCiscoTreesAndTrunks(t *testing.T) {
	t.Parallel()
	nx := replaySwitch(t, "nxos",
		capture.Output{Command: "show spanning-tree", Raw: "MST0000\nSpanning tree enabled protocol mstp\n" + treeHeader + "Eth1/7 Root FWD 2 128.7 P2p\n"},
		capture.Output{Command: "show spanning-tree mst configuration", Raw: `Name: [dc]
Revision: 3 Instances Configured: 2
Instance Vlans mapped
0 1-19,21-4094
2 20
`},
		capture.Output{Command: "show interface trunk", Raw: `Port Native Status Port
 Vlan Channel
Eth1/7 10 trunking --
Port Vlans Allowed on Trunk
Eth1/7 10,20
Port Vlans Err-disabled on Trunk
Eth1/7 20
`})
	if len(nx.Issues) != 0 || nx.L2.STP.Mode != "mstp" || !nx.L2.STP.Instances[0].VLANs.Contains(10) || nx.L2.STP.Ports[0].Instance != swtele.Some(0) {
		t.Fatalf("NX-OS %+v %+v", nx.L2.STP, nx.Issues)
	}
	if sw := nx.Interfaces.Get("Eth1/7").Switching; sw.PVID.Or(0) != 10 || !sw.Allowed.Contains(20) || !sw.Disabled.Contains(20) || sw.Passing != nil {
		t.Fatalf("unexpected NX-OS trunk %+v", sw)
	}
	ios := replaySwitch(t, "ios",
		capture.Output{Command: "show spanning-tree", Raw: "VLAN0010\nSpanning tree enabled protocol rstp\n" + treeHeader + `Gi1/0/1 Desg FWD 4 128.1 P2p
VLAN0020
Spanning tree enabled protocol rstp
` + treeHeader + "Gi1/0/1 Altn BLK 4 128.1 P2p\n"},
		capture.Output{Command: "show interfaces trunk", Raw: `Port Mode Encapsulation Status Native vlan
Gi1/0/1 on 802.1q trunking 10
Port Vlans allowed on trunk
Gi1/0/1 10,20
Port Vlans allowed and active in management domain
Gi1/0/1 10,20
Port Vlans in spanning tree forwarding state and not pruned
Gi1/0/1 10
`})
	if len(ios.Issues) != 0 || ios.L2.STP.Mode != "rapid-pvst" || ios.L2.STP.Ports[1].VLAN.Or(0) != 20 || ios.L2.STP.Ports[1].State != "blocking" {
		t.Fatalf("IOS %+v %+v", ios.L2.STP, ios.Issues)
	}
	if sw := ios.Interfaces.Get("Gi1/0/1").Switching; sw.PVID.Or(0) != 10 || !sw.Allowed.Contains(20) || sw.Passing.Contains(20) {
		t.Fatalf("unexpected IOS trunk %+v", sw)
	}
}

func TestSwitchReplayRejectsConflictingRows(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		platform, command, body string
		dim                     evidence.Dimension
	}{
		{"comware", "display stp region-configuration", "Admin Configuration\nInstance VLANs Mapped\n0 1 to 4094", swtele.DimSTP},
		{"comware", "display stp brief", "MST ID Port Role STP State Protection\n0 GE1/0/1 DESI FORWARDING NONE\n0 GE1/0/1 ALTE DISCARDING NONE", swtele.DimSTP},
		{"nxos", "show spanning-tree mst configuration", "Instance Vlans mapped\n0 1-20\n2 20", swtele.DimSTP},
		{"nxos", "show spanning-tree mst configuration", "Revision: 0 Instances Configured: 2\nInstance Vlans mapped\n0 1-20", swtele.DimSTP},
		{"ios", "show spanning-tree", "VLAN0010\nSpanning tree enabled protocol rstp\n" + treeHeader + "Gi1/0/1 Desg FWD 4 128.1 P2p\nVLAN0020", swtele.DimSTP},
		{"ios", "show interfaces trunk", "Port Mode Encapsulation Status Native vlan\nGi1/0/1 on 802.1q trunking 10\nPort Vlans allowed on trunk\nGi1/0/1 10,4095", swtele.DimInterfaces},
	} {
		d := replaySwitch(t, tc.platform, capture.Output{Command: tc.command, Raw: tc.body + "\n"})
		if d.Coverage.Complete(tc.dim) || len(d.L2.STP.Ports) != 0 || len(d.L2.STP.Instances) != 0 {
			t.Errorf("accepted %s %s %+v", tc.platform, tc.command, d.L2.STP)
		}
	}
}

func TestIOSLACPMatchesByName(t *testing.T) {
	t.Parallel()
	const summary = `Group Port-channel Protocol Ports
7 Po7(SU) LACP Gi1/0/1(P) Gi1/0/2(P)
8 Po8(SD) PAgP Gi1/0/3(D)
`
	const local = `Channel group 7
Port Flags State Priority Key Key Number State
Gi1/0/1 SA bndl 32768 0x7 0x7 0x1 0x3D
Gi1/0/2 SA bndl 32768 0x7 0x7 0x2 0x3D
`
	const partner = `Channel group 7 neighbors
Port System ID Port Number Age Flags
Gi1/0/2 8000,0200.0000.0007 0x22 2s SA
Gi1/0/1 8000,0200.0000.0007 0x21 2s SA
Priority Key Key State
Gi1/0/1 32768 7 7 0x3d
Gi1/0/2 32768 7 7 0x00
`
	d := replaySwitch(t, "ios", capture.Output{Command: "show lacp neighbor", Raw: partner}, capture.Output{Command: "show lacp internal", Raw: local}, capture.Output{Command: "show etherchannel summary", Raw: summary})
	if len(d.Issues) != 0 || !d.Aggregates[1].ForwardingDown() || d.Aggregates[1].Mode != swtele.AggPAgP {
		t.Fatalf("IOS summary %+v %+v", d.Aggregates, d.Issues)
	}
	m := d.Aggregates[0].Members
	if m[0].Flags != "ACDEF" || m[0].PartnerFlags != "ACDEF" || m[0].PartnerPort != "0x21" || !m[1].LACPAbnormal() {
		t.Fatalf("IOS member mismatch %+v", m)
	}
}

func TestNXOSLACPRequiresOperationalBits(t *testing.T) {
	t.Parallel()
	const summary = `Group Port-channel Type Protocol Member Ports
7 Po7(SU) Eth LACP Eth1/2(P)
`
	const detail = `Interface Ethernet1/2 is up
Channel group is 7 port channel is Po7
Local Port: Eth1/2
System Identifier=0x8000,02-11-22-33-44-55
Port Identifier=0x8000,0x2
Synchronization=IN_SYNC
Collecting=true
Distributing=true
Actor Oper State=0x3d
Neighbor: 1/8
Port Identifier=0x8000,0x8
Partner Oper State=0x3c
`
	for _, body := range []string{detail, strings.ReplaceAll(detail, "0x3d", ""), strings.ReplaceAll(detail, "Distributing=true", "Distributing=false"), detail + detail} {
		d := replaySwitch(t, "nxos", capture.Output{Command: "show lacp interface", Raw: body}, capture.Output{Command: "show port-channel summary", Raw: summary})
		m := d.Aggregates[0].Members[0]
		if body == detail {
			if len(d.Issues) != 0 || m.Flags != "ACDEF" || m.PartnerFlags != "CDEF" || m.LocalPort != "0x2" || m.PartnerPort != "0x8" {
				t.Fatalf("NX-OS %+v %+v", d.Aggregates, d.Issues)
			}
		} else if d.Coverage.Complete(swtele.DimAggregates) || m.Flags != "" {
			t.Fatal("missing or inconsistent flags were trusted")
		}
	}
}

func TestTreeScopeDoesNotBorrowClock(t *testing.T) {
	t.Parallel()
	for _, untimed := range []int{0, 1} {
		at := time.Unix(500, 0)
		outputs := []capture.Output{
			{Command: "display stp brief", Raw: "MST ID Port Role STP State Protection\n0 GE1/0/1 DESI FORWARDING NONE\n", RecordedAt: at},
			{Command: "display stp region-configuration", Raw: "Oper Configuration\nInstance VLANs Mapped\n0 1 to 4094\n", RecordedAt: at},
		}
		outputs[untimed].RecordedAt = time.Time{}
		d := telemetryDevice(t, "comware", outputs...)
		if d.Coverage.Status(swtele.DimSTP) != evidence.StatusPartial {
			t.Fatalf("untimed component %d inherited sibling's timestamp: %+v", untimed, d.L2.STP)
		}
	}
}
