package cli

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/query"
)

func TestEndpointSummaryGroupsForwardingPathsAcrossDevicesAndArchives(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	at := time.Now().UTC().Truncate(time.Second)
	host := netip.MustParseAddr("203.0.113.62")
	subnet := netip.MustParsePrefix("203.0.113.254/24")
	route := func(prefix netip.Prefix, proto swtele.Protocol, hops ...swtele.NextHop) swtele.ForwardingEntry {
		return swtele.ForwardingEntry{Prefix: prefix, Protocol: proto, Selected: swtele.Some(true), NextHops: hops}
	}
	table := func(vrf string, entries ...swtele.ForwardingEntry) swtele.ForwardingTable {
		return swtele.ForwardingTable{VRF: vrf, Family: "ipv4", ObservedAt: at, Coverage: evidence.StatusComplete, Entries: entries}
	}
	attached := route(subnet.Masked(), "connected", swtele.NextHop{Action: "connected", Interface: "Vlan110"})
	vtep := swtele.NextHop{Action: "encap", VRF: "default", Address: netip.MustParseAddr("198.51.100.6"),
		Preference: swtele.Some(uint64(200)), Metric: swtele.Some(uint64(0))}
	second := vtep
	second.Address = netip.MustParseAddr("198.51.100.7")
	hostRoute := netip.PrefixFrom(host, 32)
	remote := route(hostRoute, swtele.ProtoBGP, vtep, second)
	local := route(hostRoute, "hmm", swtele.NextHop{Action: "via", Address: host, Interface: "Vlan110"})
	var devices []*swtele.Device
	for i, name := range []string{"leaf-a", "leaf-b", "leaf-c", "transit"} {
		addr := netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)})
		d := swtele.New(device.Device{Name: name, Mgmt: addr}, at)
		for _, dim := range []evidence.Dimension{swtele.DimForwarding, swtele.DimInterfaces, swtele.DimAddresses} {
			d.Collect(dim, at)
			d.Observe(dim, evidence.StatusComplete)
		}
		devices = append(devices, d)
		if name == "transit" {
			d.L3.Forwarding = []swtele.ForwardingTable{table("transit", route(netip.MustParsePrefix("0.0.0.0/0"), swtele.ProtoStatic,
				swtele.NextHop{Action: "via", Interface: "Ethernet1", Address: netip.MustParseAddr("192.0.2.129")}))}
			continue
		}
		svi := d.Interfaces.Ensure("Vlan110")
		svi.Kind, svi.VRF, svi.Addresses = swtele.KindSVI, "blue", []swtele.IfAddr{{Prefix: subnet}}
		uplink := d.Interfaces.Ensure("Ethernet1")
		uplink.Kind, uplink.Addresses = swtele.KindPhysical, []swtele.IfAddr{{Prefix: netip.PrefixFrom(addr, 31)}}
		if name == "leaf-c" {
			vtep.VRF = ""
			d.L3.Forwarding = []swtele.ForwardingTable{table("blue", attached, local), table("default", route(hostRoute, swtele.ProtoBGP, vtep))}
		} else {
			d.L3.Forwarding = []swtele.ForwardingTable{table("blue", attached, remote)}
		}
	}
	id := l.save(t, devices...)
	read := func(flags ...string) string {
		t.Helper()
		var out, diag bytes.Buffer
		args := append([]string{"route", host.String(), "--batch", id}, flags...)
		if code := Run(t.Context(), args, Env{Home: l.home, Stdout: &out, Stderr: &diag}); code != 0 {
			t.Fatalf("%v: %d: %s", args, code, &diag)
		}
		return strings.Join(strings.Fields(out.String()), " ")
	}
	check := func() {
		t.Helper()
		got := read()
		for _, want := range []string{"203.0.113.62 命中 203.0.113.62/32", "共享网关接口 203.0.113.254/24 Vlan110 VRF blue 3 台设备共用",
			"blue 203.0.113.62/32 HMM - - 203.0.113.62 Vlan110 转发 RIB", "198.51.100.6 (default)", "198.51.100.7 (default)",
			"default 203.0.113.62/32 BGP 200 0 198.51.100.6 - VXLAN 封装 RIB"} {
			if !strings.Contains(got, want) {
				t.Errorf("missing %q: %s", want, got)
			}
		}
		if strings.Count(got, "blue 203.0.113.62/32 BGP") != 2 || strings.Count(got, "Destination/Mask") != 1 ||
			strings.Contains(got, "另有") || strings.Contains(got, "leaf-") || strings.Contains(got, "0.0.0.0/0") {
			t.Errorf("wrong path grouping: %s", got)
		}
		if selected := read("--select", "192.0.2.4"); !strings.Contains(selected, "transit VRF transit RIB") || !strings.Contains(selected, "0.0.0.0/0") {
			t.Errorf("selected device: %s", selected)
		}
		if scoped := read("--vrf", "blue"); strings.Contains(scoped, "default 203.0.113.62/32") || strings.Count(scoped, "blue 203.0.113.62/32") != 3 {
			t.Errorf("VRF selection: %s", scoped)
		}
		detail := read("--detail")
		for _, want := range []string{"leaf-a", "leaf-b", "leaf-c", "transit", "0.0.0.0/0"} {
			if !strings.Contains(detail, want) {
				t.Errorf("detail missing %s", want)
			}
		}
	}
	check()
	var fill workflow.BackfillResult
	l.run(t, 0, &fill, "ledger", "backfill")
	if fill.Indexed != 1 {
		t.Fatal(fill)
	}
	if err := os.Rename(filepath.Join(l.store.Root(), "ledger"), filepath.Join(l.store.Root(), "rotated")); err != nil {
		t.Fatal(err)
	}
	check()
}

func TestRouteArchiveKeepsRIBAndCEFSeparate(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	at := time.Now().UTC().Truncate(time.Second)
	d := counterSwitch(at, 0)
	d.Identity.Platform = "ios"
	dest := netip.MustParseAddr("203.0.113.101")
	subnet := netip.PrefixFrom(dest, 24).Masked()
	for _, dim := range []evidence.Dimension{swtele.DimForwarding, swtele.DimAddresses, swtele.DimInterfaces} {
		d.Collect(dim, at)
		d.Observe(dim, evidence.StatusComplete)
	}
	hop := swtele.NextHop{Action: "connected", Interface: "Vlan8", Preference: swtele.Some(uint64(0)), Metric: swtele.Some(uint64(0))}
	rib := swtele.ForwardingEntry{Prefix: subnet, Protocol: "connected", Selected: swtele.Some(true), NextHops: []swtele.NextHop{hop}}
	cef := swtele.ForwardingEntry{Prefix: netip.PrefixFrom(dest, 32), Installed: swtele.Some(true), NextHops: []swtele.NextHop{{Action: "connected", Interface: "Vlan8"}}}
	d.L3.Forwarding = []swtele.ForwardingTable{{VRF: "default", Family: "ipv4", ObservedAt: at, Coverage: evidence.StatusComplete, Entries: []swtele.ForwardingEntry{rib}}}
	for _, obs := range []swtele.RouteObservation{
		{Source: "rib", Entry: rib}, {Source: "cef", Entry: cef},
	} {
		obs.Destination, obs.ObservedAt, obs.Coverage = dest, at, evidence.StatusComplete
		d.L3.Lookups = append(d.L3.Lookups, obs)
	}
	id := l.save(t, d)
	read := func(args ...string) {
		t.Helper()
		var host []query.RouteRow
		l.run(t, 0, &host, append([]string{"route", dest.String()}, args...)...)
		if len(host) != 1 || host[0].Prefix != subnet || len(host[0].PointLookups) != 2 {
			t.Fatalf("lost distinct RIB/CEF observations: %+v", host)
		}
		var sub []query.RoutePrefixRow
		l.run(t, 0, &sub, append([]string{"route", "203.0.113.101/24"}, args...)...)
		if len(sub) != 1 || sub[0].Status != "exact" || sub[0].Destination != subnet || len(sub[0].MoreSpecific) != 0 || sub[0].Covering.Choices[0].NextHop != hop {
			t.Fatalf("point lookup leaked into subnet route table: %+v", sub)
		}
		var out, diag bytes.Buffer
		if code := Run(t.Context(), append([]string{"route", dest.String()}, args...), Env{Home: l.home, Stdout: &out, Stderr: &diag}); code != 0 ||
			!strings.Contains(out.String(), "CEF 点查") || !strings.Contains(out.String(), "RIB 点查") ||
			!strings.Contains(strings.Join(strings.Fields(out.String()), " "), "203.0.113.0/24 Direct 0 0 直连 Vlan8") || !strings.Contains(out.String(), "203.0.113.101/32") {
			t.Fatalf("host route summary: exit %d, %s %s", code, &out, &diag)
		}
	}
	read("--batch", id)
	var fill workflow.BackfillResult
	l.run(t, 0, &fill, "ledger", "backfill")
	if fill.Indexed != 1 {
		t.Fatal(fill)
	}
	if err := os.Rename(filepath.Join(l.store.Root(), "ledger"), filepath.Join(l.store.Root(), "rotated")); err != nil {
		t.Fatal(err)
	}
	read("--batch", id)
	read()
}

func TestRouteCLISeparatesEqualCostFromIncomparableCandidates(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	at := time.Now().UTC().Truncate(time.Second)
	d := counterSwitch(at, 0)
	d.Collect(swtele.DimForwarding, at)
	d.Observe(swtele.DimForwarding, evidence.StatusComplete)
	hop := func(ip string, metric uint64) swtele.NextHop {
		return swtele.NextHop{Action: "via", Address: netip.MustParseAddr(ip), Interface: "Ethernet1",
			Preference: swtele.Some(uint64(110)), Metric: swtele.Some(metric)}
	}
	igp := swtele.ForwardingEntry{Prefix: netip.MustParsePrefix("203.0.113.0/25"), Protocol: swtele.ProtoOSPF, Candidate: true,
		NextHops: []swtele.NextHop{hop("192.0.2.1", 20), hop("192.0.2.2", 20), hop("192.0.2.3", 30)}}
	other := igp
	other.Prefix = netip.MustParsePrefix("203.0.113.128/25")
	bgp := other
	bgp.Protocol, bgp.NextHops = swtele.ProtoBGP, []swtele.NextHop{hop("192.0.2.4", 1)}
	d.L3.Forwarding = []swtele.ForwardingTable{{Family: "ipv4", Coverage: evidence.StatusComplete, ObservedAt: at, Entries: []swtele.ForwardingEntry{igp, other, bgp}}}
	id := l.save(t, d)
	for _, tt := range []struct{ target, selection string }{
		{"203.0.113.8", swtele.SelectionEqualCost}, {"203.0.113.0/25", swtele.SelectionEqualCost},
		{"203.0.113.129", swtele.SelectionIncomparable}, {"203.0.113.128/25", swtele.SelectionIncomparable},
	} {
		var out, diag bytes.Buffer
		args := []string{"route", tt.target, "--batch", id}
		if code := Run(t.Context(), args, Env{Home: l.home, Stdout: &out, Stderr: &diag}); code != 0 {
			t.Fatalf("%v: exit %d, %s", args, code, &diag)
		}
		got := out.String()
		if !strings.Contains(got, routeSelectionText(tt.selection)) || strings.Contains(got, "192.0.2.3") ||
			!strings.Contains(got, "192.0.2.1") || !strings.Contains(got, "192.0.2.2") ||
			strings.Contains(got, "192.0.2.4") != (tt.selection == swtele.SelectionIncomparable) {
			t.Fatalf("%s: %s", tt.target, got)
		}
	}
}
