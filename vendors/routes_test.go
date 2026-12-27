package vendors_test

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors"
)

func TestIOSRouteMasksAndContinuation(t *testing.T) {
	t.Parallel()
	const routes = "Routing Table: blue\nGateway of last resort is not set\n" +
		"  192.0.2.0/28 is subnetted, 1 subnets\n" +
		"O E2 192.0.2.32 [110/20] via 198.51.100.1, 1d02h, Gi1/1\n" +
		"              [110/25] via 198.51.100.2, 1d02h, Gi1/2\n" +
		"S 203.0.113.8/32 [1/0] via 198.51.100.3\n"
	d := decode(t, "ios", "lab#", out("lab#", "show ip route vrf blue", routes))
	table := d.L3.Table("blue", "ipv4")
	if table == nil || len(table.Entries) != 2 {
		t.Fatalf("table = %+v", table)
	}
	e := table.Entries[0]
	if e.Prefix.String() != "192.0.2.32/28" || e.Protocol != "ospf" || !e.Selected.Or(false) || e.Installed.OK || len(e.NextHops) != 2 ||
		e.NextHops[0].Preference.Or(0) != 110 || e.NextHops[1].Metric.Or(0) != 25 || e.NextHops[0].Metric.Or(0) != 20 || e.NextHops[1].Interface != "GigabitEthernet1/2" || table.Entries[1].NextHops[0].Action != "recursive" {
		t.Fatalf("routes = %+v", table.Entries)
	}
}

func TestStoneOSIsolatesInstalledPathsByVRouter(t *testing.T) {
	t.Parallel()
	const routes = "Codes: K - kernel route\n  I - ISIS, * - FIB route\nRouting Table for Virtual Router <blue>\n" +
		"S>* 0.0.0.0/0 [1/0/0] via 192.0.2.1, ethernet0/1\n" +
		"S 203.0.113.1/32 [1/0/0] via 192.0.2.2 inactive\n" +
		"Routing Table for Virtual Router <green>\nS>* 203.0.113.0/24 [1/0/0] is directly connected, null0\n"
	d := decode(t, "hillstone", "lab#", out("lab#", "show ip route", routes))
	ip := netip.MustParseAddr("203.0.113.1")
	for vrf, want := range map[string]string{"blue": "via", "green": "discard"} {
		table := d.L3.Table(vrf, "ipv4")
		if table == nil {
			t.Fatalf("missing %s", vrf)
		}
		entries, source := table.LongestMatch(ip)
		if len(entries) != 1 || source != "fib" || entries[0].NextHops[0].Action != want || entries[0].NextHops[0].CostTuple != "[1/0/0]" || entries[0].NextHops[0].Metric.OK {
			t.Fatalf("%s = %+v (%s)", vrf, entries, source)
		}
	}
}

func TestPANOSFIBCountsAndVRFLookup(t *testing.T) {
	t.Parallel()
	const routes = "total virtual-router shown: 1\nvirtual-router name: blue\ninterfaces:\n  ethernet1/1\nroute table:\n" +
		"number of fib entries for this fib: 2\nnumber of fib entries shown: 2\nid destination nexthop flags interface mtu\n" +
		"1 0.0.0.0/0 192.0.2.2 ug ethernet1/1 1500\n"
	for _, tc := range []struct {
		last   string
		status evidence.Status
	}{
		{"2 203.0.113.0/24 tenant u blue/i3 0\n", evidence.StatusComplete},
		{"", evidence.StatusPartial},
	} {
		raw := out("lab>", "show routing fib", routes+tc.last)
		raw.RecordedAt = time.Now().UTC()
		d, err := vendors.Decode(t.Context(), device.Device{Platform: "panos"}, capture.Capture{Outputs: []capture.Output{raw}}, vendors.Options{})
		if err != nil {
			t.Fatal(err)
		}
		table := d.L3.Table("blue", "ipv4")
		if table == nil || !table.ObservedAt.Equal(raw.RecordedAt) || table.Coverage != tc.status {
			t.Fatalf("metadata: %+v", table)
		}
		entries, _ := table.LongestMatch(netip.MustParseAddr("203.0.113.1"))
		if len(entries) != 0 && !tc.status.Complete() || tc.status.Complete() && (len(entries) != 1 || entries[0].NextHops[0] != (swtele.NextHop{Action: "lookup", VRF: "tenant", Reported: swtele.ReportedRouteFields{NextHop: "tenant", Interface: "blue/i3"}})) {
			t.Fatalf("match = %+v", entries)
		}
	}
}

func TestStoneOSUsesOnlyLabeledTupleValues(t *testing.T) {
	t.Parallel()
	const routes = "Codes: K - kernel route\n  * - FIB route, [distance/weight/metric]\nRouting Table for Virtual Router <blue>\n" +
		"O>* 203.0.113.0/24 [110/5/20] via 192.0.2.1, ethernet0/1\n"
	d := decode(t, "hillstone", "lab#", out("lab#", "show ip route", routes))
	table := d.L3.Table("blue", "ipv4")
	if table == nil || !table.Coverage.Complete() || len(table.Entries) != 1 {
		t.Fatalf("table: %+v", table)
	}
	h := table.Entries[0].NextHops[0]
	if h.Preference.Or(0) != 110 || h.Metric.Or(0) != 20 || h.CostTuple != "[110/5/20]" {
		t.Fatalf("labeled path: %+v", h)
	}
}

func TestIOSDefaultMarkerInsideProtocolCode(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ code, protocol string }{{"O*E2", "ospf"}, {"D*EX", "eigrp"}, {"S*", "static"}} {
		t.Run(tc.code, func(t *testing.T) {
			t.Parallel()
			route := "Gateway of last resort is 192.0.2.1 to network 0.0.0.0\n" + tc.code + " 0.0.0.0/0 [110/17] via 192.0.2.1, 00:10:00, Gi1/1\nC 192.0.2.0/24 is directly connected, Gi1/1"
			d := decode(t, "ios", "lab#", out("lab#", "show ip route", route))
			table := d.L3.Table("default", "ipv4")
			if table == nil {
				t.Fatal("missing IPv4 table")
			}
			entries, source := table.LongestMatch(netip.MustParseAddr("203.0.113.7"))
			if len(entries) != 1 || source != "rib" || entries[0].Prefix.Bits() != 0 || string(entries[0].Protocol) != tc.protocol || len(entries[0].NextHops) != 1 || entries[0].NextHops[0].Reported.Protocol != tc.code || entries[0].NextHops[0].Metric.Or(0) != 17 {
				t.Fatalf("default route: %+v, status %s", entries, table.Coverage)
			}
		})
	}
}

func TestPANOSRIBActiveAndInstalledSources(t *testing.T) {
	t.Parallel()
	row := func(prefix, hop, metric, flags, age, port, as string) string {
		return fmt.Sprintf("%-22s%-20s%-8s%-9s%-6s%-14s%s\n", prefix, hop, metric, flags, age, port, as)
	}
	header := row("destination", "nexthop", "metric", "flags", "age", "interface", "next-AS")
	body := "VIRTUAL ROUTER: blue (id 1)\n" + header + row("203.0.113.0/24", "vr tenant", "10", "A S", "", "", "") + row("203.0.113.0/24", "192.0.2.1", "20", "S", "", "ethernet1/1", "") + "total routes shown: 2\n"
	rib := out("lab>", "show routing route", body)
	rib.RecordedAt = time.Unix(100, 0).UTC()
	d := decode(t, "panos", "lab>", rib)
	table := d.L3.Table("blue", "ipv4")
	if table == nil || !table.Coverage.Complete() || table.Source() != "rib" || len(table.Entries) != 2 || table.Entries[1].Selected.Or(true) || table.Entries[0].NextHops[0].VRF != "tenant" {
		t.Fatal("lost active, inactive or cross-VR route")
	}
	fib := out("lab>", "show routing fib", "virtual-router name: blue\nnumber of fib entries shown: 1\nid destination nexthop flags interface mtu\n1 203.0.113.0/24 192.0.2.2 ug ethernet1/2 1500\n")
	fib.RecordedAt = rib.RecordedAt.Add(-time.Second)
	d = decode(t, "panos", "lab>", fib, rib)
	if got := d.L3.Table("blue", "ipv4"); got == nil || got.Source() != "fib" {
		t.Fatal("newer RIB replaced installed table")
	}
	empty := out("lab>", "show routing fib", "virtual-router name: blue\nnumber of fib entries shown: 0\nid destination nexthop flags interface mtu\n")
	empty.RecordedAt = fib.RecordedAt
	d = decode(t, "panos", "lab>", empty, rib)
	encoded, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	var replay swtele.Device
	if err := json.Unmarshal(encoded, &replay); err != nil {
		t.Fatal(err)
	}
	for _, device := range []*swtele.Device{d, &replay} {
		got := device.L3.Table("blue", "ipv4")
		if got == nil || got.Source() != "fib" || !got.ObservedAt.Equal(empty.RecordedAt) {
			t.Fatalf("empty installed table lost: %+v", got)
		}
		entries, source := got.LongestMatch(netip.MustParseAddr("203.0.113.1"))
		if source != "fib" || len(entries) != 0 {
			t.Fatalf("empty FIB yielded a route: %+v (%s)", entries, source)
		}
	}
}
