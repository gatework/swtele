package comware_test

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors/comware"
)

func TestRoutingTableRepresentsSelectedPaths(t *testing.T) {
	const body = `Destinations : 3  Routes : 4
Destination/Mask   Proto  Pre Cost NextHop Interface
203.0.113.0/24 O_ASE1 150 5 192.0.2.1 XGE1/0/1
                            192.0.2.2 XGE1/0/2
192.0.2.0/24 Direct 0 0 192.0.2.3 Vlan30
198.51.100.0/24 Static 60 0 0.0.0.0 NULL0
`
	for _, tc := range []struct {
		body   string
		status evidence.Status
	}{{body, evidence.StatusComplete}, {body + "unknown\n", evidence.StatusPartial}, {body[:len(body)-len("198.51.100.0/24 Static 60 0 0.0.0.0 NULL0\n")], evidence.StatusPartial}} {
		raw := out("display ip routing-table", tc.body)
		d, err := comware.Decode(t.Context(), device.Device{}, capture.Capture{Outputs: []capture.Output{raw}}, comware.Options{})
		if err != nil || len(d.L3.Forwarding) != 1 {
			t.Fatalf("table missing: %v", err)
		}
		table := d.L3.Forwarding[0]
		if table.Coverage != tc.status || d.Coverage.Status(swtele.DimForwarding) != tc.status || table.ObservedAt != raw.RecordedAt {
			t.Fatalf("table metadata = %+v", table)
		}
		e := table.Entries[0]
		if !e.Selected.Or(false) || e.Installed.OK || e.Protocol != swtele.ProtoOSPF || len(e.NextHops) != 2 ||
			e.NextHops[0].Metric.Or(0) != 5 || e.NextHops[1].Preference.Or(0) != 150 || table.Entries[1].NextHops[0].Preference != swtele.Some(uint64(0)) || e.NextHops[1].Interface != "Ten-GigabitEthernet1/0/2" || e.NextHops[1].Action != "via" || table.Entries[1].NextHops[0].Action != "connected" {
			t.Fatalf("routes = %+v", table.Entries)
		}
		if e.NextHops[0].Reported != (swtele.ReportedRouteFields{Protocol: "O_ASE1", NextHop: "192.0.2.1", Interface: "XGE1/0/1"}) ||
			e.NextHops[1].Reported != (swtele.ReportedRouteFields{Protocol: "O_ASE1", NextHop: "192.0.2.2", Interface: "XGE1/0/2"}) {
			t.Fatalf("lost ECMP source columns: %+v", e.NextHops)
		}
		direct := table.Entries[1].NextHops[0]
		if direct.Address.IsValid() || direct.Reported != (swtele.ReportedRouteFields{Protocol: "Direct", NextHop: "192.0.2.3", Interface: "Vlan30"}) {
			t.Fatalf("direct route's reported and forwarding addresses: %+v", direct)
		}
		if tc.status == evidence.StatusComplete {
			drop := table.Entries[2].NextHops[0]
			if drop.Action != "discard" || drop.Address.IsValid() || drop.Interface != "" || drop.Reported != (swtele.ReportedRouteFields{Protocol: "Static", NextHop: "0.0.0.0", Interface: "NULL0"}) {
				t.Fatalf("discard route column values: %+v", drop)
			}
		}
	}
}

func TestDirectHostRouteForSubnetAddressSurvivesDecode(t *testing.T) {
	const body = `Destinations : 3 Routes : 3
Destination/Mask Proto Pre Cost NextHop Interface
192.0.2.0/24 Direct 0 0 192.0.2.1 Vlan10
192.0.2.0/32 Direct 0 0 192.0.2.1 Vlan10
192.0.2.1/32 Direct 0 0 127.0.0.1 InLoop0
`
	raw := out("display ip routing-table", body)
	d, err := comware.Decode(t.Context(), device.Device{}, capture.Capture{Outputs: []capture.Output{raw}}, comware.Options{})
	if err != nil || len(d.L3.Forwarding) != 1 {
		t.Fatalf("missing table: %v", err)
	}
	for _, tc := range []struct {
		address, prefix, action string
	}{
		{"192.0.2.0", "192.0.2.0/32", "connected"},
		{"192.0.2.1", "192.0.2.1/32", "local"},
		{"192.0.2.2", "192.0.2.0/24", "connected"},
	} {
		entries, source := d.L3.Forwarding[0].LongestMatch(netip.MustParseAddr(tc.address))
		if source != "rib" || len(entries) != 1 || entries[0].Prefix.String() != tc.prefix ||
			entries[0].Protocol != "connected" || len(entries[0].NextHops) != 1 || entries[0].NextHops[0].Action != tc.action {
			t.Fatalf("lookup %s: %v %v", tc.address, source, entries)
		}
	}
}

func TestAllRoutesVRFSections(t *testing.T) {
	const body = `VPN instance: public instance
Destinations : 0 Routes : 0
VPN instance: blue
Destinations : 1 Routes : 1
Destination/Mask Proto Pre Cost NextHop Interface
203.0.113.0/24 Static 60 0 192.0.2.1 Vlan2
`
	raw := out("display ip routing-table all-routes", body)
	d, err := comware.Decode(t.Context(), device.Device{}, capture.Capture{Outputs: []capture.Output{raw}}, comware.Options{})
	if err != nil || len(d.L3.Forwarding) != 2 {
		t.Fatalf("missing tables: %v", err)
	}
	a, b := d.L3.Forwarding[0], d.L3.Forwarding[1]
	if a.VRF != "" || len(a.Entries) != 0 || b.VRF != "blue" || len(b.Entries) != 1 || a.Coverage != evidence.StatusComplete || b.Coverage != evidence.StatusComplete {
		t.Fatalf("tables = %+v", d.L3.Forwarding)
	}
}

func TestIPv6RouteCompleteness(t *testing.T) {
	const body = `Destinations : 1 Routes : 1
Destination: 2001:db8:1::/64  Protocol  : Static
NextHop    : fe80::1           Preference: 60
Interface  : XGE1/0/1          Cost      : 0
`
	for _, tc := range []struct {
		body   string
		status evidence.Status
	}{
		{body, evidence.StatusComplete}, {body[:len(body)-len("Interface  : XGE1/0/1          Cost      : 0\n")], evidence.StatusPartial}, {"% Unrecognized command\n", evidence.StatusFailed},
	} {
		raw := out("display ipv6 routing-table", tc.body)
		d, err := comware.Decode(t.Context(), device.Device{}, capture.Capture{Outputs: []capture.Output{raw}}, comware.Options{})
		if err != nil || d.Coverage.Status(swtele.DimForwarding) != tc.status {
			t.Fatalf("coverage = %+v %v", d, err)
		}
		if tc.status == evidence.StatusComplete {
			tab := d.L3.Forwarding[0]
			n := tab.Entries[0].NextHops[0]
			if tab.Family != "ipv6" || n.Preference.Or(0) != 60 || n.Metric != swtele.Some(uint64(0)) || n.Action != "via" || n.Address.String() != "fe80::1" || n.Interface != "Ten-GigabitEthernet1/0/1" {
				t.Fatalf("table = %+v", tab)
			}
		} else if tc.status == evidence.StatusFailed && len(d.L3.Forwarding) != 0 {
			t.Fatal("rejection published a table")
		}
	}
}

func TestOverlappingRouteCommandsKeepSampleTime(t *testing.T) {
	const body = `Destinations : 1 Routes : 1
Destination/Mask Proto Pre Cost NextHop Interface
0.0.0.0/0 Static 60 0 192.0.2.1 Vlan2
`
	public := out("display ip routing-table", body)
	all := out("display ip routing-table all-routes", "VPN instance: public instance\n"+strings.Replace(body, "192.0.2.1", "192.0.2.2", 1))
	for _, tc := range []struct {
		offset time.Duration
		next   string
	}{{time.Minute, "192.0.2.2"}, {-time.Minute, "192.0.2.1"}} {
		all.RecordedAt = public.RecordedAt.Add(tc.offset)
		d, err := comware.Decode(t.Context(), device.Device{}, capture.Capture{Outputs: []capture.Output{all, public}}, comware.Options{})
		if err != nil || len(d.L3.Forwarding) != 1 {
			t.Fatalf("expected one public table: %v", err)
		}
		tab := d.L3.Forwarding[0]
		if !tab.ObservedAt.Equal(public.RecordedAt.Add(max(0, tc.offset))) || tab.Entries[0].NextHops[0].Address.String() != tc.next {
			t.Fatalf("stale table: %+v", tab)
		}
	}
}

func TestMultipleFullRowsCountOneDestinationAndKeepTheirPathColumns(t *testing.T) {
	t.Parallel()
	const body = `Destinations : 1 Routes : 3
Destination/Mask Proto Pre Cost NextHop Interface
203.0.113.0/24 O_ASE1 150 20 192.0.2.1 Vlan8
203.0.113.0/24 O_ASE2 150 10 192.0.2.2 Vlan9
                            192.0.2.3 Vlan10
`
	d, err := comware.Decode(t.Context(), device.Device{}, capture.Capture{Outputs: []capture.Output{out("display ip routing-table", body)}}, comware.Options{})
	if err != nil || len(d.L3.Forwarding) != 1 {
		t.Fatalf("decode: %v", err)
	}
	table := d.L3.Forwarding[0]
	entries, _ := table.LongestMatch(netip.MustParseAddr("203.0.113.9"))
	if len(entries) != 2 || entries[0].Protocol != swtele.ProtoOSPF || entries[1].Protocol != swtele.ProtoOSPF || len(entries[0].NextHops) != 1 || len(entries[1].NextHops) != 2 {
		t.Fatalf("path or destination count: %+v", table)
	}
	first, second, last := entries[0].NextHops[0], entries[1].NextHops[0], entries[1].NextHops[1]
	if first.Reported.Protocol != "O_ASE1" || first.Metric.Or(0) != 20 || second.Reported.Protocol != "O_ASE2" ||
		last.Reported.Protocol != "O_ASE2" || last.Metric.Or(0) != 10 || last.Reported.Interface != "Vlan10" {
		t.Fatalf("subtype, cost or interface crossed between rows: %+v", entries)
	}
}
