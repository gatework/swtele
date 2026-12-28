package vendors_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/check"
	"github.com/gatework/swtele/metrics"
	"github.com/gatework/swtele/query"
	"github.com/gatework/swtele/vendors"
)

func TestCiscoStatusOnly(t *testing.T) {
	t.Parallel()
	row := func(port, name, status, vlan, duplex, speed, media string) string {
		return fmt.Sprintf("%-12s %-18s %-12s %-5s %-7s %-6s %s\n", port, name, status, vlan, duplex, speed, media)
	}
	body := row("Port", "Name", "Status", "Vlan", "Duplex", "Speed", "Type") +
		row("Eth1/1", "uplink 10 full 1", "connected", "10", "full", "1000", "copper") +
		row("Eth1/2", "", "disabled", "10", "auto", "auto", "copper") +
		"Eth1/4   traffic mirror   monitoring  10   full   1000   copper\n" +
		row("Eth1/3", "", "new-status", "10", "auto", "auto", "copper")
	for platform, cmd := range map[string]string{vendors.IOS: "show interfaces status", vendors.NXOS: "show interface status"} {
		d, err := vendors.Decode(t.Context(), device.Device{Platform: platform}, capture.Capture{
			Prompt: "sw#", Outputs: []capture.Output{out("sw#", cmd, body)},
		}, vendors.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if !d.Interfaces.Get("Eth1/1").Up() || d.Interfaces.Get("Eth1/1").Desc != "uplink 10 full 1" || !d.Interfaces.Get("Eth1/2").Disabled(nil) ||
			d.Interfaces.Get("Eth1/3").Oper != swtele.StateUnknown || d.Interfaces.Get("Eth1/4").Oper != swtele.StateMonitoring ||
			d.Interfaces.Get("Eth1/4").Desc != "traffic mirror" || d.Coverage.Status(swtele.DimInterfaces) != evidence.StatusPartial {
			t.Errorf("%s status-only ports = %+v, coverage %s", platform, d.Interfaces.All(), d.Coverage.Status(swtele.DimInterfaces))
		}
		// A stale summary cannot disable a port whose detailed response shows it up.
		disabled := row("Port", "Name", "Status", "Vlan", "Duplex", "Speed", "Type") +
			row("Eth1/2", "stale", "disabled", "10", "auto", "auto", "copper")
		d = decodeLinkConflict(t, platform, cmd, out("sw#", cmd, disabled),
			out("sw#", strings.TrimSuffix(cmd, " status"), "Eth1/2 is up, line protocol is up\n  Description: live\n"))
		if i := d.Interfaces.Get("Eth1/2"); !i.Up() || i.Disabled(nil) || i.Desc != "live" || i.DownCause != swtele.CauseNone {
			t.Errorf("%s detail and summary disagree: %+v", platform, i)
		}
	}
}

func out(prompt, cmd, body string) capture.Output {
	return capture.Output{Command: cmd, Raw: cmd + "\n" + strings.TrimPrefix(body, "\n") + prompt, Prompt: prompt}
}

func decode(t *testing.T, platform, prompt string, outs ...capture.Output) *swtele.Device {
	t.Helper()
	d, err := vendors.Decode(t.Context(), device.Device{Platform: platform}, capture.Capture{Prompt: prompt, Outputs: outs}, vendors.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, dim := range d.Coverage.Dimensions() {
		if s := d.Coverage.Status(dim); s != evidence.StatusComplete {
			t.Errorf("%s %s = %s %v", platform, dim, s, d.Issues)
		}
	}
	return d
}

func TestHillstone(t *testing.T) {
	t.Parallel()
	p := "fw1(M)#"
	d := decode(t, "hillstone", p,
		out(p, "show interface", "\nH:physical state;A:admin state;L:link state;P:protocol state;U:up;D:down;K:ha keep up;C:lacp down\n====\nInterface name       IPv4 address/mask    Zone name       H A L P MAC address     Description\n----\nethernet0/1          192.0.2.1/24         trust           U U U U 7473.e201.15df  uplink\n"),
		out(p, "show transceiver", "Transceiver status information is shown as below:\n================       ethernet0/1       =====================\nSFP+/XFP information:\t\tVENDOR / 230101\nSerial Number: \t\t\tSN0000TEST2\nModule temperature: \t\t21.80\t C\nModule temperature normal range:[0.00 , 70.00]\nTx supply voltage: \t\t3.30\t V\nTx bias current: \t\t6.24\tmA\nRx optical power:\t\t-12.93\tdBm\nRx optical power normal range:[-9.90 , -1.00]\n===============================================================\n"),
		out(p, "show cpu", "Average cpu utilization : 1.3%\nCurrent cpu utilization : 4.1%\nLast 1 minute : 1.6%\nLast 5 minutes : 1.6%\nLast 15 minutes : 1.6%\n"),
	)
	i := d.Interfaces.Get("ethernet0/1")
	if i == nil || !i.Up() || i.Desc != "uplink" || i.Addresses[0].Prefix.String() != "192.0.2.1/24" {
		t.Fatalf("interface %+v", i)
	}
	if rx := i.Optics.Lanes[0].RxPower; rx.Value.V != -12.93 || rx.Th.LowAlarm.V != -9.9 || rx.Level() != swtele.LevelAlarm {
		t.Errorf("optics %+v", rx)
	}
	if d.Stack == nil || d.Stack.Members[0].Role != "master" || d.System.CPU[0].Min5.V != 1.6 {
		t.Errorf("ha/cpu %+v %+v", d.Stack, d.System.CPU)
	}
}

func TestAlteon(t *testing.T) {
	t.Parallel()
	p := ">> Standalone ADC - Information#"
	d := decode(t, "radware", p,
		out(p, "/info/link", "------------------------------------------------------------------\nAlias    Port   Speed   Duplex    Flow Ctrl       Link\n------   ----   -----   -------   --TX---RX--     -----\n1        1      10G*    full*     no*    no*      up\n3        3      any     any       yes    yes      disabled\n* = value set by configuration; not autonegotiated.\n"),
		out(p, "/info/l2/fdb/dump", "     MAC address    VLAN Port   Trunk State Age Referenced SPs Learned port Referenced ports\n  ----------------- ---- ------ ----- ----- --- -------------- ------------ ----------------\n  00:00:5e:00:01:01 1117 1             FWD       1-6            1            1\n"),
		out(">> Port 1 Statistics#", "/stats/port 1/if", "------------------------------------------------------------------\nInterface statistics for port 1:\n                     ifHCIn Counters       ifHCOut Counters\nOctets:             1016                   398\nErrors:                            5                      0\nPer second Interface statistics:\nOctets:                    100               50\n"),
	)
	i := d.Interfaces.Get("1")
	if !i.Up() || i.Speed.V != 1e10 || i.Counters.In.Errors.V != 5 || i.Rates.InBps.V != 800 {
		t.Errorf("port 1 %+v", i)
	}
	if d.Interfaces.Get("3").DownCause != swtele.CauseAdmin || len(d.L2.MACs) != 1 || d.L2.MACs[0].Port != "1" {
		t.Errorf("port 3 / fdb %+v", d.L2.MACs)
	}
}

func TestPANOS(t *testing.T) {
	t.Parallel()
	p := "admin@fw1(active)>"
	d := decode(t, "palo_alto", p,
		capture.Output{Command: "show transceiver all", Prompt: p, Raw: p + " show transceiver all\n\n--------\n         Port   Temperature      Voltage      Current    Tx Power    Rx Power\n--------\n ethernet1/19       30.75 C       3.29 V      6.36 mA     0.50 mW     0.00 mW\n" + p},
	)
	ln := d.Interfaces.Get("ethernet1/19").Optics.Lanes[0]
	if ln.TxPower.Value.V != -3.01 || !ln.RxPower.Dark() {
		t.Errorf("mW conversion %+v %+v", ln.TxPower, ln.RxPower)
	}
	if d.Stack.Members[0].Role != "active" || d.System.Hostname != "fw1" {
		t.Errorf("ha %+v %q", d.Stack, d.System.Hostname)
	}
}

func TestIOS(t *testing.T) {
	t.Parallel()
	p := "core1#"
	d := decode(t, "cisco_ios", p,
		out(p, "show interfaces", "TwentyFiveGigE1/0/1 is up, line protocol is up (connected)\n  Hardware is Twenty Five Gigabit Ethernet, address is 4464.3cb0.1461 (bia 4464.3cb0.1461)\n  Description: to-ips\n  MTU 1500 bytes, BW 10000000 Kbit/sec, DLY 10 usec,\n  Full-duplex, 10Gb/s, link type is auto, media type is SFP-10GBase-SR\n  5 minute input rate 207330000 bits/sec, 29143 packets/sec\n     31313584398 packets input, 26239446480682 bytes, 0 no buffer\n     0 runts, 0 giants, 0 throttles\n     4 input errors, 3 CRC, 0 frame, 0 overrun, 0 ignored\n"),
		out(p, "show etherchannel summary", "Group  Port-channel  Protocol    Ports\n------+-------------+-----------+-----------------------------------------------\n81     Po81(SU)       LACP        Twe1/0/1(P)    Twe2/0/1(D)\n"),
		out(p, "show processes cpu sorted", "CPU utilization for five seconds: 3%/1%; one minute: 2%; five minutes: 7%\n PID Runtime(ms)     Invoked      uSecs   5Sec   1Min   5Min TTY Process\n"),
	)
	i := d.Interfaces.Get("Twe1/0/1")
	if i == nil || i.Speed.V != 1e10 || i.Counters.CRC.V != 3 || i.Counters.In.Errors.V != 4 || i.Aggregate != "Port-channel81" {
		t.Fatalf("interface %+v", i)
	}
	if a := d.Aggregate("Po81"); a.Mode != swtele.AggLACP || !a.Members[0].Selected || a.Members[1].Selected || d.System.CPU[0].Min5.V != 7 {
		t.Errorf("etherchannel/cpu %+v", a)
	}
}

func TestOfflineHardwareAndMenus(t *testing.T) {
	t.Parallel()
	d := decode(t, vendors.Hillstone, "fw#",
		out("fw#", "show chassis", "Platform: chassis-2\nDRAM: 8192MB\n"),
		out("fw#", "show module", "Slot  State  Module Type       Serial Number\n----  -----  ----------------  -------------\n2     Online Interface board   board-1\n"))
	if d.System.Model != "chassis-2" || d.System.InstalledMemory.Or(0) != 8<<30 || len(d.System.Modules) != 1 {
		t.Fatalf("hardware %+v", d.System)
	}
	if m := d.System.Modules[0]; m.Slot != 2 || m.Model != "Interface board" || m.Serial != "board-1" || m.Status != "Online" {
		t.Errorf("module %+v", m)
	}
	d = decode(t, vendors.Comware, "<sw>", out("<sw>", "display alarm",
		"Chassis  Slot  CPU  Level  Info\n1        -     -    Error  A fan is absent.\n"),
		out("<sw>", "display alarm active", "Seq  Level  Time                 Info\n2    Major  2026-01-01 12:00:00  A link went down.\n"))
	if a := d.System.Alarms; len(a) != 2 || a[0].Unit.Chassis != 1 || a[0].Level != "Error" || a[1].Sequence.Or(0) != 2 || !a[1].At.OK {
		t.Errorf("alarms %+v", a)
	}
	d = decode(t, vendors.Alteon, "adc#", out("adc#", "/info/l3/bgp", "[BGP Menu]\npeer - Show all BGP peers\n"))
	if d.Coverage.Status(swtele.DimBGP) != evidence.StatusNotRequested {
		t.Error("a navigation menu supplied routing coverage")
	}
}

func TestLaneIdentityAndDOM(t *testing.T) {
	t.Parallel()
	ios := decode(t, vendors.IOS, "sw#", out("sw#", "show interfaces transceiver detail",
		"  Receive Power\nGi1/1 4 -15 10 8 -8 -12\nGi1/1 2 -3 4 3 -10 -13\n  Transmit Power\nGi1/1 4 -2 5 4 -7 -9\n"))
	lanes := ios.Interfaces.Get("Gi1/1").Optics.Lanes
	if len(lanes) != 2 || lanes[0].Index != 2 || lanes[1].Index != 4 ||
		lanes[0].RxPower.Value.Or(0) != -3 || lanes[1].RxPower.Level() != swtele.LevelAlarm || lanes[1].TxPower.Value.Or(0) != -2 {
		t.Fatalf("IOS lanes %+v", lanes)
	}

	const nxBody = "Ethernet1/1\n  transceiver is present\n"
	c := capture.Capture{Outputs: []capture.Output{{Command: "show interface transceiver details", Raw: nxBody +
		"Lane Number:4\n Rx Power -6 dBm\nLane Number:0\n Rx Power -39 dBm\nLane Number:2\n Rx Power -5 dBm"}}}
	d, err := vendors.Decode(t.Context(), device.Device{Platform: vendors.NXOS}, c, vendors.Options{})
	if err != nil {
		t.Fatal(err)
	}
	lanes = d.Interfaces.Get("Eth1/1").Optics.Lanes
	if d.Coverage.Status(swtele.DimOptics) != evidence.StatusPartial || len(lanes) != 2 ||
		lanes[0].Index != 2 || lanes[0].RxPower.Value.Or(0) != -5 || lanes[1].Index != 4 || lanes[1].RxPower.Value.Or(0) != -6 {
		t.Fatalf("NX-OS lanes %+v", lanes)
	}

	for _, tc := range []struct{ platform, cmd, body, port string }{
		{vendors.PANOS, "show transceiver all", " ethernet1/1 0 C 0 V 0 mA 0 mW 0 mW", "ethernet1/1"},
		{vendors.Alteon, "/info/transceiver", "1 0 0 0 -40 -40 Test PN Rev SN Date", "1"},
		{vendors.NXOS, "show interface transceiver details", nxBody + " Temperature 0 C\n Voltage 0 V\n Current 0 mA\n Tx Power -40 dBm\n Rx Power -40 dBm", "Eth1/1"},
		{vendors.IOS, "show interfaces transceiver detail", "  Temperature Data\nGi1/1 0 1 2 3 4\n  Voltage Data\nGi1/1 0 1 2 3 4\n  Current Data\nGi1/1 0 1 2 3 4\n  Transmit Power\nGi1/1 -40 1 2 3 4\n  Receive Power\nGi1/1 -40 1 2 3 4", "Gi1/1"},
		{vendors.Comware, "display transceiver diagnosis interface", "GigabitEthernet1/0/1 transceiver diagnostic information:\n Current diagnostic parameters:\n Temp.(C) Voltage(V) Bias(mA) RX power(dBm) TX power(dBm)\n 0 0 0 -40 -40", "GE1/0/1"},
		{vendors.Hillstone, "show transceiver", "=== ethernet0/1 ===\nModule temperature: 0\nTx supply voltage: 0\nTx bias current: 0\nTx optical power: -40\nRx optical power: -40", "ethernet0/1"},
	} {
		t.Run(tc.platform, func(t *testing.T) {
			t.Parallel()
			d := decode(t, tc.platform, "sw#", out("sw#", tc.cmd, tc.body+"\n"))
			x := d.Interfaces.Get(tc.port).Optics
			if !x.Present || x.DOM != swtele.DOMUnsupported || len(x.Lanes) != 0 || x.Temp.Value.OK {
				t.Fatalf("placeholder %+v", x)
			}
		})
	}
}

func TestOpticalEvidenceConsumers(t *testing.T) {
	t.Parallel()
	const port = "ethernet1/1"
	cat, err := check.Catalog()
	if err != nil {
		t.Fatal(err)
	}
	rule, ok := cat.Lookup("optics.rx_power")
	if !ok {
		t.Fatal("missing optics rule")
	}
	for _, tc := range []struct {
		row      string
		dom      swtele.DOMSupport
		rx       swtele.Opt[float64]
		findings int
	}{
		{"0 C 0 V 0 mA 0 mW 0 mW", swtele.DOMUnsupported, swtele.Opt[float64]{}, 0},
		{"0 C 0 V 0 mA 0.5 mW 0 mW", swtele.DOMSupported, swtele.Some(swtele.NoLight), 1},
	} {
		d := decode(t, vendors.PANOS, "fw>", out("fw>", "show transceiver all", port+" "+tc.row+"\n"),
			out("fw>", "show interface all", port+" 10 1000/full/up 00:11:22:33:44:55\n"))
		devs := []*swtele.Device{d}
		rows := (query.Context{}).Optics(devs)
		if len(rows) != 1 || rows[0].Optic.DOM != tc.dom || query.Dark()(rows[0]) != tc.rx.OK {
			t.Fatalf("inconsistent query for %s", tc.row)
		}
		got := metrics.From("test", d.Observed, devs)
		if rx := got.Devices[d.Identity.Mgmt.String()].Ports[port].Rx; rx != tc.rx {
			t.Fatalf("metrics rx %v, want %v", rx, tc.rx)
		}
		findings, err := rule.Evaluate(t.Context(), assess.Input[*check.Target]{Model: &check.Target{Device: d}})
		if err != nil || len(findings) != tc.findings {
			t.Fatalf("optics findings %d, want %d, err %v", len(findings), tc.findings, err)
		}
	}

	// A missing bias or power is not evidence for an all-zero module.
	d := decode(t, vendors.Hillstone, "fw#", out("fw#", "show transceiver",
		"=== ethernet0/1 ===\nModule temperature: 0\nTx supply voltage: 0\nRx optical power: -3\n"))
	x := d.Interfaces.Get("ethernet0/1").Optics
	if x.DOM == swtele.DOMUnsupported || x.Lanes[0].RxPower.Value.Or(0) != -3 {
		t.Fatal("lost measured power on a partially observed module")
	}
}
