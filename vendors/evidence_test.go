package vendors_test

import (
	"encoding/json"
	"net/netip"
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

func decodeResponse(t *testing.T, platform string, response capture.Output) (*swtele.Device, vendors.OutputReport) {
	t.Helper()
	var report vendors.OutputReport
	d, err := vendors.Decode(t.Context(), device.Device{Platform: platform},
		capture.Capture{Outputs: []capture.Output{response}},
		vendors.Options{OnOutput: func(r vendors.OutputReport) { report = r }})
	if err != nil {
		t.Fatal(err)
	}
	return d, report
}

func TestNXOSARPSections(t *testing.T) {
	t.Parallel()
	const command = "show ip arp vrf all"
	const blue = "IP ARP Table for context blue\nTotal number of entries: 2\n" +
		"Address Age MAC Address Interface Flags\n" +
		"192.0.2.1 0.5 0200.0000.0001 Vlan10 +\n192.0.2.2 00:00:01 INCOMPLETE Vlan10\n"
	const red = "IP ARP Table for VRF \"red\"\nTotal number of entries: 1\n" +
		"192.0.2.1 00:00:05 0200.0000.0002 Vlan20\n"
	const empty = "IP ARP Table for context default\nTotal number of entries: 0\n"
	d := decode(t, vendors.NXOS, "sw#", out("sw#", command, blue+red+empty))
	entries := d.L3.ARP
	if len(entries) != 3 || entries[0].VRF != "blue" || entries[1].VRF != "blue" || entries[2].VRF != "red" ||
		entries[0].IP != entries[2].IP || !entries[1].Incomplete ||
		entries[0].Age.Or(0) != time.Second/2 || entries[2].VLAN != 20 {
		t.Fatalf("ARP scopes or incomplete rows lost: %+v", entries)
	}
	for _, tc := range []struct {
		name, body        string
		valid, mismatches int
	}{
		{"offsetting counts", strings.Replace(blue, "entries: 2", "entries: 1", 1) +
			strings.Replace(red, "entries: 1", "entries: 2", 1), 3, 2},
		{"invalid IP", strings.Replace(red, "192.0.2.1", "192.0.2.999", 1), 0, 1},
		{"invalid MAC", strings.Replace(red, "0200.0000.0002", "bad", 1), 0, 1},
		{"zero MAC", strings.Replace(red, "0200.0000.0002", "0000.0000.0000", 1), 0, 1},
		{"invalid VLAN", strings.Replace(red, "Vlan20", "Vlan4095", 1), 0, 1},
		{"invalid age", strings.Replace(red, "00:00:05", "unknown-age", 1), 0, 1},
		{"mixed age units", strings.Replace(red, "00:00:05", "1m2", 1), 0, 1},
		{"age overflow", strings.Replace(red, "00:00:05", "9223372037", 1), 0, 1},
		{"invalid count", strings.Replace(red, "entries: 1", "entries: -1", 1), 1, 0},
		{"missing context", blue + strings.Replace(red, "VRF \"red\"", "context", 1), 2, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d, report := decodeResponse(t, vendors.NXOS, out("sw#", command, tc.body))
			if d.Coverage.Status(swtele.DimARP) != evidence.StatusPartial || len(d.L3.ARP) != tc.valid ||
				report.Issues["count_mismatch"] != tc.mismatches {
				t.Errorf("ARP entries=%d report=%+v", len(d.L3.ARP), report)
			}
		})
	}
}

func TestIOSOctetDirection(t *testing.T) {
	t.Parallel()
	const header = "GigabitEthernet1/0/1 is up, line protocol is up\n"
	const input = "1 packets input, 50 bytes, 0 no buffer\n"
	const output = "9 packets output, 90 bytes, 0 underruns\n"
	var missing swtele.Opt[uint64]
	for _, tc := range []struct {
		name, rows string
		in, out    swtele.Opt[uint64]
		status     evidence.Status
	}{
		{"output only", output, missing, swtele.Some(uint64(90)), evidence.StatusComplete},
		{"reversed", output + input, swtele.Some(uint64(50)), swtele.Some(uint64(90)), evidence.StatusComplete},
		{"ambiguous", "42 bytes\n", missing, missing, evidence.StatusPartial},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d, report := decodeResponse(t, vendors.IOS, out("sw#", "show interfaces", header+tc.rows))
			c := d.Interfaces.Get("Gi1/0/1").Counters
			if c.In.Octets != tc.in || c.Out.Octets != tc.out || report.Status != tc.status {
				t.Errorf("octets in=%v out=%v, report=%+v", c.In.Octets, c.Out.Octets, report)
			}
		})
	}
}

func TestDetailPrecedesDownSummary(t *testing.T) {
	t.Parallel()
	const errDisabled = "Port     Name     Status        Reason\nEth1/2   edge     err-disabled  link-flap\n"
	const up = "Eth1/2 is up, line protocol is up\n"
	for _, tc := range []struct {
		platform, name, command, detail, summaryCommand, summary string
		cause                                                    swtele.DownCause
	}{
		{vendors.IOS, "Eth1/2", "show interfaces", up, "show interfaces status err-disabled", errDisabled, swtele.CauseErrDisabled},
		{vendors.NXOS, "Eth1/2", "show interface", up, "show interface status err-disabled", errDisabled, swtele.CauseErrDisabled},
		{vendors.Comware, "GE1/0/1", "display interface", "GigabitEthernet1/0/1\nCurrent state: UP\n",
			"display interface brief down", "Interface Link Cause\nGE1/0/1 DOWN Not connected\n", swtele.CauseNotConnected},
	} {
		t.Run(tc.platform, func(t *testing.T) {
			t.Parallel()
			summary := out("sw#", tc.summaryCommand, tc.summary)
			detail := out("sw#", tc.command, tc.detail)
			for _, outputs := range [][]capture.Output{{summary, detail}, {detail, summary}} {
				d := decodeLinkConflict(t, tc.platform, tc.summaryCommand, outputs...)
				if i := d.Interfaces.Get(tc.name); i == nil || !i.Up() || i.DownCause != swtele.CauseNone {
					t.Errorf("stale summary overrode detail: %+v", i)
				}
			}
			d := decode(t, tc.platform, "sw#", summary)
			if i := d.Interfaces.Get(tc.name); i == nil || i.Oper != swtele.StateDown || i.DownCause != tc.cause {
				t.Errorf("missing summary-only state: %+v", i)
			}
		})
	}
}

func TestComwareVLANLists(t *testing.T) {
	t.Parallel()
	const header = "GigabitEthernet1/0/1\nPort link-type: Trunk\n"
	const permit = " VLAN permitted: 1(default vlan), 10-12\n"
	const tagged = " Tagged VLANs: 10-11\n                 20\n"
	const untagged = " Untagged VLANs: 1\n"
	for _, tc := range []struct {
		name, body, allowed string
		invalid             bool
	}{
		{"explicit permitted", permit + tagged + untagged, "1,10-12", false},
		{"permuted", untagged + tagged + permit, "1,10-12", false},
		{"tagged and untagged", untagged + tagged, "1,10-11,20", false},
		{"none", " VLAN permitted: None\n", "", false},
		{"invalid token", " VLAN permitted: 10,bad\n", "", true},
		{"out of range", " Tagged VLANs: 1-4095\n", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d, report := decodeResponse(t, vendors.Comware, out("sw#", "display interface", header+tc.body))
			allowed := d.Interfaces.Get("GE1/0/1").Switching.Allowed
			if tc.invalid {
				if allowed != nil || report.Status != evidence.StatusPartial || report.Issues["bad_value"] == 0 {
					t.Errorf("invalid list became a fact: %v, %+v", allowed, report)
				}
			} else if allowed == nil || allowed.Compact() != tc.allowed || report.Status != evidence.StatusComplete {
				t.Errorf("VLANs = %v, report=%+v", allowed, report)
			}
		})
	}
}

func TestHillstoneRateWindow(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, window, up string
		valid            bool
	}{
		{"measured", "5", "100", true},
		{"zero", "0", "1", false},
		{"duration overflow", "9223372037", "1", false},
		{"integer overflow", "18446744073709551616", "1", false},
		{"counter overflow", "5", "18446744073709551616", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			line := "Interface ethernet0/1 Vsys 1 last " + tc.window + "sec : up " + tc.up + " down 0\n"
			d, report := decodeResponse(t, vendors.Hillstone, out("fw#", "show statistics-set predef_if_bw current", line))
			if _, err := json.Marshal(d); err != nil {
				t.Fatal(err)
			}
			i := d.Interfaces.Get("ethernet0/1")
			if tc.valid {
				if i == nil || i.Rates.Window != 5*time.Second || i.Rates.OutBps.Or(0) != 160 ||
					i.Rates.InBps != swtele.Some(0.0) || report.Status != evidence.StatusComplete {
					t.Errorf("missing measured rate: %+v %+v", i, report)
				}
			} else if report.Status != evidence.StatusPartial || report.Issues["bad_value"] != 1 ||
				i != nil && (i.Rates.InBps.OK || i.Rates.OutBps.OK) {
				t.Errorf("invalid measurement became a fact: %+v %+v", i, report)
			}
		})
	}
}

func TestPANOSLLDPAddressesAndNeighbors(t *testing.T) {
	t.Parallel()
	const command = "show lldp neighbors all"
	const body = "Local information:\nLocal Interface: ethernet1/1\n" +
		"Neighbor information:\nSystem Name: edge1\nManagement Address IPv4: 192.0.2.1\n" +
		"Neighbor information:\nSystem Name: edge2\nManagement Address IPv6: 2001:db8::2\n"
	d := decode(t, vendors.PANOS, "fw>", out("fw>", command, body))
	var addresses []netip.Addr
	for _, n := range d.Neighbors {
		if n.LocalPort != "ethernet1/1" {
			t.Errorf("wrong local interface: %q", n.LocalPort)
		}
		addresses = append(addresses, n.MgmtAddr)
	}
	if !slices.Equal(addresses, []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::2")}) {
		t.Fatalf("management addresses: %v", addresses)
	}
	bad := strings.Replace(body, "IPv4:", "IPv6:", 1)
	d, report := decodeResponse(t, vendors.PANOS, out("fw>", command, bad))
	if report.Status != evidence.StatusPartial || len(d.Neighbors) != 2 || d.Neighbors[0].MgmtAddr.IsValid() {
		t.Errorf("accepted wrong address family: %+v %+v", d.Neighbors, report)
	}
	const addressOnly = "Local information:\nLocal Interface: ethernet1/2\n" +
		"Neighbor information:\nManagement Address IPv4: 192.0.2.3\n"
	d, report = decodeResponse(t, vendors.PANOS, out("fw>", command, addressOnly+"Local information:\nNeighbor information:\nSystem Name: orphan\n"))
	if report.Status != evidence.StatusPartial || len(d.Neighbors) != 1 ||
		d.Neighbors[0].MgmtAddr != netip.MustParseAddr("192.0.2.3") || d.Neighbors[0].LocalPort != "ethernet1/2" {
		t.Errorf("missing local port or management identity mishandled: %+v %+v", d.Neighbors, report)
	}
}

func TestUnverifiedNeighborFormatsStayPartial(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		platform, command string
		dim               evidence.Dimension
	}{
		{vendors.PANOS, "show routing protocol bgp summary", swtele.DimBGP},
		{vendors.PANOS, "show lacp aggregate-ethernet all", swtele.DimAggregates},
		{vendors.Alteon, "/info/l3/ospf/nbr", swtele.DimOSPF},
		{vendors.Alteon, "/info/l3/bgp/summary", swtele.DimBGP},
	} {
		t.Run(tc.command, func(t *testing.T) {
			t.Parallel()
			d, report := decodeResponse(t, tc.platform, out("lab#", tc.command, "unrecognized data row\n"))
			if d.Coverage.Status(tc.dim) != evidence.StatusPartial || report.Unparsed != 1 ||
				len(d.L3.Peers) != 0 || len(d.Aggregates) != 0 {
				t.Errorf("unverified format became evidence: %+v", report)
			}
		})
	}
}
