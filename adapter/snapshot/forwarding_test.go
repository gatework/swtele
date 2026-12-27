package snapshot

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
)

func TestForwardingValidatesVRFAndFamily(t *testing.T) {
	t.Parallel()
	tab := swtele.ForwardingTable{Family: "ipv6", VRF: "blue", Coverage: evidence.StatusComplete, ObservedAt: time.Now(), Entries: []swtele.ForwardingEntry{{
		Prefix: netip.MustParsePrefix("2001:db8:1::/64"), Selected: swtele.Some(true), NextHops: []swtele.NextHop{{Action: "via", Address: netip.MustParseAddr("2001:db8::1"), Interface: "Ethernet1"}},
	}}}
	v4 := swtele.ForwardingTable{Family: "ipv4", VRF: "blue", Coverage: evidence.StatusComplete, ObservedAt: tab.ObservedAt, Entries: []swtele.ForwardingEntry{}}
	if err := checkForwarding([]swtele.ForwardingTable{tab, v4}); err != nil {
		t.Fatal(err)
	}
	if err := checkForwarding([]swtele.ForwardingTable{tab, tab}); err == nil {
		t.Fatal("accepted duplicate IPv6 VRF")
	}
	hop := &tab.Entries[0].NextHops[0]
	hop.Address = netip.MustParseAddr("fe80::1")
	if err := checkForwarding([]swtele.ForwardingTable{tab}); err != nil {
		t.Fatal("valid link-local gateway on an interface", err)
	}
	hop.Action = "recursive"
	if err := checkForwarding([]swtele.ForwardingTable{tab}); err == nil {
		t.Fatal("accepted recursive link-local gateway")
	}
	hop.Address = netip.MustParseAddr("fe80::1%eth1")
	hop.Action = "via"
	if err := checkForwarding([]swtele.ForwardingTable{tab}); err == nil {
		t.Fatal("accepted embedded zone")
	}
	hop.Address = netip.MustParseAddr("192.0.2.1")
	if err := checkForwarding([]swtele.ForwardingTable{tab}); err == nil {
		t.Fatal("accepted IPv4 gateway for IPv6 route")
	}
	tab.Family = "ipv4"
	if err := checkForwarding([]swtele.ForwardingTable{tab}); err == nil {
		t.Fatal("accepted IPv6 prefix for IPv4 table")
	}
}

func TestRoutePathAttributesValidateOptionalSources(t *testing.T) {
	t.Parallel()
	n := swtele.NextHop{ReportedFrom: netip.MustParseAddr("192.0.2.1"), AdvertisingRouter: netip.MustParseAddr("198.51.100.2"), CostTuple: "[1/0/0]"}
	if !validRouteAttributes(n, swtele.ProtoOSPF) || validRouteAttributes(n, swtele.ProtoBGP) {
		t.Fatal("advertising router belongs to OSPF")
	}
	n.AdvertisingRouter = netip.Addr{}
	n.CostTuple = "unknown"
	if validRouteAttributes(n, swtele.ProtoBGP) {
		t.Fatal("unexpected cost tuple")
	}
	n.CostTuple = ""
	n.ReportedFrom = netip.MustParseAddr("ff02::1")
	if validRouteAttributes(n, swtele.ProtoBGP) {
		t.Fatal("multicast reporting source")
	}
}

func TestForwardingObservedSource(t *testing.T) {
	t.Parallel()
	prefix := netip.MustParsePrefix("192.0.2.0/24")
	rib := swtele.ForwardingEntry{Prefix: prefix, Selected: swtele.Some(false)}
	fib := swtele.ForwardingEntry{Prefix: prefix, Installed: swtele.Some(false)}
	for _, tc := range []struct {
		name, source string
		entries      []swtele.ForwardingEntry
		valid        bool
	}{
		{"empty FIB", "fib", []swtele.ForwardingEntry{}, true},
		{"empty RIB", "rib", []swtele.ForwardingEntry{}, true},
		{"unknown source", "other", []swtele.ForwardingEntry{}, false},
		{"FIB with selection only", "fib", []swtele.ForwardingEntry{rib}, false},
		{"RIB with installation", "rib", []swtele.ForwardingEntry{fib}, false},
		{"legacy inferred", "", []swtele.ForwardingEntry{fib}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tab := swtele.ForwardingTable{
				Family: "ipv4", ObservedAt: time.Unix(10, 0), Coverage: evidence.StatusComplete,
				ObservedSource: tc.source, Entries: tc.entries,
			}
			if err := checkForwarding([]swtele.ForwardingTable{tab}); (err == nil) != tc.valid {
				t.Fatalf("valid=%v, err=%v", tc.valid, err)
			}
		})
	}
}
