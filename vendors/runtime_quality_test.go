package vendors_test

import (
	"slices"
	"testing"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors"
)

func TestInferenceUsesConsistentLatestSuccessfulEvidence(t *testing.T) {
	t.Parallel()
	nx := capture.Output{Command: "show port-channel summary", Raw: "Group Port- Type Protocol Member Ports\n"}
	failed := capture.Output{Command: nx.Command, Failure: "timeout"}
	ios := capture.Output{Command: "show interfaces", Raw: "GigabitEthernet1/0/1 is up, line protocol is up\n"}
	for _, tc := range []struct {
		c    []capture.Output
		want string
	}{
		{[]capture.Output{nx, failed}, ""},
		{[]capture.Output{nx, failed, ios}, vendors.IOS},
		{[]capture.Output{{Command: nx.Command, Raw: "% Invalid input detected at '^' marker.\n"}, ios}, vendors.IOS},
		{[]capture.Output{{Command: nx.Command, Identity: evidence.IdentityMismatch}, ios}, vendors.IOS},
		{[]capture.Output{nx, ios}, ""},
		{[]capture.Output{ios, nx}, ""},
		{[]capture.Output{{Command: "show ip route", Raw: "IP Route Table for VRF \"foo\"\nGateway of last resort is unknown\n"}}, ""},
	} {
		if got, ok := vendors.Resolve("", capture.Capture{Outputs: tc.c}); got != tc.want || ok != (tc.want != "") {
			t.Errorf("Resolve(%v) = %q, %v, want %q", tc.c, got, ok, tc.want)
		}
	}
}

func TestDependentReadsDoNotSharePlanStorage(t *testing.T) {
	const platform = "h3c_wireless"
	reads := vendors.DependentReads(platform)
	for i, r := range reads {
		if len(r.ExceptModels) > 0 {
			reads[i].Command = ""
			reads[i].ExceptModels[0] = ""
			if next := vendors.DependentReads(platform)[i]; next.Command == "" || next.ExceptModels[0] == "" {
				t.Fatal("mutable catalog")
			}
			return
		}
	}
	t.Fatal("missing model-dependent read")
}

func TestRuntimeResourceCoverage(t *testing.T) {
	t.Parallel()
	const cpu = "CPU states : 4.0% user, 6.0% kernel, 90.0% idle\n"
	const mem = "Memory usage: 100K total, 40K used, 60K free\n"
	const oneMinute = "Slot 2 CPU 0 CPU usage:\n  85% in last 1 minute\n"
	const complete, partial, absent = evidence.StatusComplete, evidence.StatusPartial, evidence.StatusNotRequested
	for _, tc := range []struct {
		platform, cmd, body string
		cpu, mem            evidence.Status
		wantCPU             float64
	}{
		{vendors.NXOS, "show system resources", cpu + mem, complete, complete, 10},
		{vendors.NXOS, "show system resources", cpu, complete, partial, 10},
		{vendors.NXOS, "show system resources", mem, partial, complete, -1},
		{vendors.NXOS, "show system resources", cpu + "Memory usage: 18446744073709551615K total, 40K used, 60K free\n", complete, partial, 10},
		{vendors.PANOS, "show system resources", "%Cpu(s): .. id\nMiB Mem : 100 total, 60 free, 40 used\n", partial, complete, -1},
		{vendors.Comware, "display cpu-usage", oneMinute, complete, absent, 85},
		{vendors.Comware, "display cpu-usage", "Slot 1 CPU 0 CPU usage:\n" + oneMinute, partial, absent, 85},
		{vendors.IOS, "show processes cpu sorted", "CPU utilization for five seconds: 101%/1%; one minute: 2%; five minutes: 7%\n", partial, absent, 7},
		{vendors.Hillstone, "show cpu", "Current cpu utilization : 101%\n", partial, absent, -1},
		{vendors.Alteon, "/stats/sp/allcpu", "SP 1 : [##..] 50%\n", complete, absent, 50},
		{vendors.Alteon, "/stats/sp/allmem", "SP 1 : [##..] 50%\n", absent, complete, -1},
	} {
		t.Run(tc.platform, func(t *testing.T) {
			t.Parallel()
			d, r := decodeResponse(t, tc.platform, capture.Output{Command: tc.cmd, Raw: tc.body})
			if d.Coverage.Status(swtele.DimCPU) != tc.cpu || d.Coverage.Status(swtele.DimMemory) != tc.mem {
				t.Errorf("wrong dimensions: %+v, report %+v", d.Coverage, r)
			}
			got := -1.0
			for _, c := range d.System.CPU {
				if v, ok := c.Utilization(); ok {
					got = v
				}
			}
			if got != tc.wantCPU {
				t.Errorf("CPU = %v, want %v", got, tc.wantCPU)
			}
		})
	}
}

func TestAlteonIndependentProcessorEvidence(t *testing.T) {
	t.Parallel()
	if cmds := vendors.CommandsFor("radware", []evidence.Dimension{swtele.DimMemory}, false); !slices.Equal(cmds, []string{"/stats/sp/allmem"}) {
		t.Fatalf("memory read plan: %v", cmds)
	}
	c := capture.Capture{Outputs: []capture.Output{{Command: "/stats/sp/allcpu", Failure: "timeout"}, {Command: "/stats/sp/allmem", Raw: "SP 1 : [##..] 50%\n"}}}
	d, err := vendors.Decode(t.Context(), device.Device{Platform: vendors.Alteon}, c, vendors.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if d.Coverage.Status(swtele.DimCPU) != evidence.StatusFailed || !d.Coverage.Status(swtele.DimMemory).Complete() {
		t.Errorf("CPU failure invalidated memory: %+v", d.Coverage)
	}
}

func TestUnrecognizedComwareLinkIsPartial(t *testing.T) {
	t.Parallel()
	d, r := decodeResponse(t, vendors.Comware, capture.Output{Command: "display interface", Raw: "GigabitEthernet1/0/1\nCurrent state: NOVEL\n"})
	if d.Coverage.Status(swtele.DimInterfaces) != evidence.StatusPartial || r.Issues["bad_value"] != 1 {
		t.Errorf("invalid link became a complete observation: %+v", r)
	}
}

func TestUnreliableInterfaceBlocks(t *testing.T) {
	t.Parallel()
	const ios = "GigabitEthernet1/0/1 is up, line protocol is up\n"
	for _, tc := range []struct {
		name, platform, command, port, body string
		line                                int
	}{
		{"IOS repeated", vendors.IOS, "show interfaces", "Gi1/0/1", ios + ios, 2},
		{"IOS alias", vendors.IOS, "show interfaces", "Gi1/0/1", ios + "Gi1/0/1 is administratively down, line protocol is down\n", 2},
		{"IOS deleted", vendors.IOS, "show interfaces", "Gi1/0/1", "GigabitEthernet1/0/1 is deleted, line protocol is down\n", 1},
		{"NXOS alias", vendors.NXOS, "show interface", "Eth1/1", "Ethernet1/1 is up\nEth1/1 is admin down\n", 2},
		{"Comware alias", vendors.Comware, "display interface", "GE1/0/1", "GigabitEthernet1/0/1\nCurrent state: UP\nGE1/0/1\nCurrent state: DOWN\n", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d, r := decodeResponse(t, tc.platform, capture.Output{Command: tc.command, Raw: tc.body})
			if d.Coverage.Status(swtele.DimInterfaces) != evidence.StatusPartial || r.Status != evidence.StatusPartial ||
				len(d.Issues) != 1 || d.Issues[0].Source == nil || d.Issues[0].Source.Line != tc.line {
				t.Fatalf("missing interface evidence gap %+v, %+v", r, d.Issues)
			}
			i := d.Interfaces.Get(tc.port)
			if i == nil || i.Admin != swtele.StateUnknown || i.Oper != swtele.StateUnknown || i.Protocol != swtele.StateUnknown || i.DownCause != swtele.CauseNone {
				t.Fatalf("unreliable interface retained a link verdict %+v", i)
			}
		})
	}
}

func TestInterfaceBlocksAreScopedToOneOutput(t *testing.T) {
	t.Parallel()
	const one = "GigabitEthernet1/0/1\nCurrent state: UP\n"
	const two = "GigabitEthernet1/0/2\nCurrent state: UP\n"
	const brief = "Interface Link Speed Duplex Type PVID Description\nGE1/0/1 UP 1G F A 10\nGE1/0/2 UP 1G F A 20\n"
	c := capture.Capture{Outputs: []capture.Output{
		{Command: "display interface", Raw: two + two},
		{Command: "display interface", Raw: one + one + two},
		{Command: "display interface brief", Raw: brief},
	}}
	d, err := vendors.Decode(t.Context(), device.Device{Platform: vendors.Comware}, c, vendors.Options{OnOutput: func(r vendors.OutputReport) {
		if r.Index == 2 && !r.Status.Complete() {
			t.Errorf("a separate brief is not a repeated declaration: %+v", r)
		}
	}})
	if err != nil {
		t.Fatal(err)
	}
	if i := d.Interfaces.Get("GE1/0/1"); i == nil || i.Oper != swtele.StateUnknown || i.Admin != swtele.StateUnknown {
		t.Errorf("brief revived an ambiguous port %+v", i)
	}
	if i := d.Interfaces.Get("GE1/0/2"); i == nil || !i.Up() || i.Switching == nil || i.Switching.PVID.Or(0) != 20 {
		t.Errorf("valid detail and brief did not merge %+v", i)
	}
}

func TestMeasuredRateWindows(t *testing.T) {
	t.Parallel()
	const ios = "GigabitEthernet1/0/1 is up, line protocol is up\n"
	const nx = "Ethernet1/1 is up\n"
	const cw = "GigabitEthernet1/0/1\nCurrent state: UP\n"
	const bad = "9223372037 seconds input rate 100 bits/sec, 1 packets/sec\n"
	const mixed = "30 seconds input rate 100 bits/sec, 1 packets/sec\n5 minutes output rate 0 bits/sec, 0 packets/sec\n"
	for _, tc := range []struct {
		platform, cmd, body string
		valid               bool
	}{
		{vendors.IOS, "show interfaces", ios + bad, false},
		{vendors.NXOS, "show interface", nx + bad, false},
		{vendors.Comware, "display interface", cw + "Last 0 seconds input: 2 packets/sec 30 bytes/sec 1%\n", false},
		{vendors.IOS, "show interfaces", ios + mixed, true},
		{vendors.NXOS, "show interface", nx + mixed, true},
	} {
		t.Run(tc.platform, func(t *testing.T) {
			t.Parallel()
			d, r := decodeResponse(t, tc.platform, capture.Output{Command: tc.cmd, Raw: tc.body})
			rates := d.Interfaces.All()[0].Rates
			if d.Coverage.Status(swtele.DimRates).Complete() != tc.valid || !d.Coverage.Status(swtele.DimInterfaces).Complete() || rates.InBps.OK ||
				rates.OutBps.OK != tc.valid || !tc.valid && rates.Window != 0 {
				t.Errorf("misleading sample window: %+v report %+v", rates, r)
			}
		})
	}
}

func TestInvalidBriefEvidence(t *testing.T) {
	t.Parallel()
	const header = "Interface Link Speed Duplex Type PVID Description\n"
	for _, row := range []string{"GE1/0/1 NOVEL 1G F A 10", "GE1/0/1 UP 1GJUNK F A 10", "GE1/0/1 UP 1G F A 4095"} {
		d, r := decodeResponse(t, vendors.Comware, capture.Output{Command: "display interface brief", Raw: header + row + "\n"})
		if d.Coverage.Status(swtele.DimInterfaces) != evidence.StatusPartial {
			t.Errorf("malformed brief accepted: %q %+v", row, r)
		}
	}
}

func TestARPBindingIsValidatedBeforeProjection(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ platform, cmd, body string }{
		{vendors.Comware, "display arp all", "IP address MAC address VLAN/VSI name Interface Aging Type\n192.0.2.1 INVALID 8 BAGG100 959 D\n"},
		{vendors.NXOS, "show ip arp vrf all", "192.0.2.1 0.5 0000.0000.0000 Vlan10 +\n"},
		{vendors.IOS, "show ip arp", "Internet 192.0.2.999 2 0200.0000.0001 ARPA Vlan10\n"},
		{vendors.PANOS, "show arp all", "vlan.4095 192.0.2.1 02:00:00:00:00:01 ethernet1/1 c 30\n"},
		{vendors.Hillstone, "show arp", "Internet 192.0.2.1 9223372037 0200.0000.0001 ARPA ethernet0/1\n"},
		{vendors.Alteon, "/info/l3/arp/dump", "192.0.2.1 P 00:00:00:00:00:00 1 2 FWD\n"},
	} {
		t.Run(tc.platform, func(t *testing.T) {
			t.Parallel()
			d, r := decodeResponse(t, tc.platform, capture.Output{Command: tc.cmd, Raw: tc.body})
			if len(d.L3.ARP) != 0 || r.Status != evidence.StatusPartial {
				t.Errorf("bad binding accepted: %+v report %+v", d.L3.ARP, r)
			}
		})
	}
	for _, mac := range []string{"Incomplete", "0200.0000.0001"} {
		d, r := decodeResponse(t, vendors.IOS, capture.Output{Command: "show ip arp", Raw: "Internet 192.0.2.1 0 " + mac + " ARPA Vlan10\n"})
		if !r.Status.Complete() || len(d.L3.ARP) != 1 || d.L3.ARP[0].Incomplete != (mac == "Incomplete") || !d.L3.ARP[0].Age.OK {
			t.Errorf("valid binding lost: %+v report %+v", d.L3.ARP, r)
		}
	}
}

func TestStoneOSPercentageOnly(t *testing.T) {
	t.Parallel()
	d, r := decodeResponse(t, vendors.Hillstone, capture.Output{Command: "show memory", Raw: "The percentage of memory utilization: 72.5%\n"})
	if !r.Status.Complete() || len(d.System.Memory) != 1 {
		t.Fatalf("memory: %+v", r)
	}
	if got, ok := d.System.Memory[0].UsedPercent(); !ok || got != 72.5 {
		t.Errorf("memory usage = %v, %v", got, ok)
	}
}

func TestPANOSHardwareSpeed(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		speed  string
		bps    swtele.Opt[uint64]
		status evidence.Status
	}{
		{"1000", swtele.Some(uint64(1_000_000_000)), evidence.StatusComplete},
		{"auto", swtele.Opt[uint64]{}, evidence.StatusComplete},
		{"ukn", swtele.Opt[uint64]{}, evidence.StatusComplete},
		{"--", swtele.Opt[uint64]{}, evidence.StatusComplete},
		{"unknown", swtele.Opt[uint64]{}, evidence.StatusComplete},
		{"-1", swtele.Opt[uint64]{}, evidence.StatusPartial},
		{"18446744073710", swtele.Opt[uint64]{}, evidence.StatusPartial},
		{"18446744073709551616", swtele.Opt[uint64]{}, evidence.StatusPartial},
	} {
		d, r := decodeResponse(t, vendors.PANOS, capture.Output{Command: "show interface all", Raw: "ethernet1/1 10 " + tc.speed + "/full/up 00:11:22:33:44:55\n"})
		i := d.Interfaces.Get("ethernet1/1")
		if i == nil || !i.Up() || i.Speed != tc.bps || r.Status != tc.status || d.Coverage.Status(swtele.DimInterfaces) != tc.status || !d.Coverage.Status(swtele.DimAddresses).Complete() {
			t.Errorf("speed %q: interface %+v, report %+v", tc.speed, i, r)
		}
	}
}
