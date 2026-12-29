package locate_test

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/topology"
)

func TestDeviceMACUsesQueriedIdentity(t *testing.T) {
	t.Parallel()
	target := mac("0200-0000-0011")
	ip := netip.MustParseAddr("198.51.100.20")
	for _, reverse := range []bool{false, true} {
		owner := sw("owner", "192.0.2.1", "0200-0000-0001")
		reporter := sw("reporter", "192.0.2.2", "0200-0000-0002")
		reporter.L3.ARP = []swtele.ARPEntry{{MAC: target, IP: ip}}
		names := []string{"GE1/0/1", "Vlan20"}
		devices := []*swtele.Device{owner, reporter}
		if reverse {
			slices.Reverse(names)
			slices.Reverse(devices)
		}
		for _, name := range names {
			owner.Interfaces.Ensure(name)
		}
		port(owner, "GE1/0/1", true).MAC = target
		svi := owner.Interfaces.Get("Vlan20")
		svi.MAC = mac("0200-0000-0022")
		svi.Addresses = []swtele.IfAddr{{Prefix: netip.PrefixFrom(ip, 24)}}
		query := func() locate.Location {
			l := ledger.New("owner", owner.Observed, devices)
			return locate.New(l, topology.Build(l), locate.Options{}).Locate(target.String())
		}
		got := query()
		if got.MAC != target || got.Confidence != locate.Device || got.Interface != "GE1/0/1" || got.IP.IsValid() || len(got.Notes) == 0 || len(got.Bindings) != 1 || got.Bindings[0].IP != ip {
			t.Errorf("ARP changed MAC ownership: %+v", got)
		}
		port(owner, "GE1/0/2", true).MAC = target
		if got := query(); got.MAC != target || got.Confidence != locate.Device || got.Interface != "" || len(got.Access) != 0 {
			t.Errorf("multiple interfaces identified one port: %+v", got)
		}
	}
}

func TestDeviceUplinkEvidence(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		edit func(a, b *swtele.Device)
		want bool
	}{
		{"reciprocal", nil, true},
		{"one way", func(_, b *swtele.Device) { b.Neighbors = nil }, false},
		{"shared", func(a, _ *swtele.Device) {
			a.Neighbors = append(a.Neighbors, swtele.Neighbor{Protocol: "lldp", LocalPort: "GE1/0/1", System: "desk"})
		}, false},
		{"multiple remote ports", func(a, _ *swtele.Device) {
			n := a.Neighbors[0]
			n.Port = "GE1/0/3"
			a.Neighbors = append(a.Neighbors, n)
		}, false},
		{"multiple local ports", func(_, b *swtele.Device) {
			n := b.Neighbors[0]
			n.Port = "GE1/0/3"
			b.Neighbors = append(b.Neighbors, n)
		}, false},
		{"partial", func(_, b *swtele.Device) { b.Observe(swtele.DimNeighbors, evidence.StatusPartial) }, false},
		{"untimed", func(a, _ *swtele.Device) { delete(a.Collected, swtele.DimNeighbors) }, false},
		{"old neighbors", func(a, b *swtele.Device) {
			a.Collect(swtele.DimNeighbors, a.Observed.Add(-time.Hour))
			b.Collect(swtele.DimNeighbors, b.Observed.Add(-time.Hour))
		}, false},
		{"wide interval", func(a, b *swtele.Device) {
			a.Collect(swtele.DimNeighbors, a.Observed.Add(-40*time.Second))
			b.Collect(swtele.DimNeighbors, b.Observed.Add(-80*time.Second))
		}, false},
		{"expired", func(_, b *swtele.Device) { b.Collect(swtele.DimNeighbors, b.Observed.Add(-2*time.Minute)) }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := sw("a", "192.0.2.1", "0200-0000-0001")
			b := sw("b", "192.0.2.2", "0200-0000-0002")
			i := port(a, "GE1/0/1", true)
			i.Addresses = []swtele.IfAddr{{Prefix: netip.MustParsePrefix("198.51.100.1/24")}}
			i.MAC = mac("0200-0000-0011")
			port(b, "GE1/0/2", true)
			a.Neighbors = []swtele.Neighbor{{Protocol: "lldp", LocalPort: i.Name, System: "b", Port: "GE1/0/2"}}
			b.Neighbors = []swtele.Neighbor{{Protocol: "lldp", LocalPort: "GE1/0/2", System: "a", Port: i.Name}}
			devices := []*swtele.Device{a, b}
			for _, d := range devices {
				d.Observe(swtele.DimNeighbors, evidence.StatusComplete)
				d.Collect(swtele.DimNeighbors, a.Observed)
			}
			a.Collect(swtele.DimInterfaces, a.Observed)
			a.Collect(swtele.DimAddresses, a.Observed)
			if tc.edit != nil {
				tc.edit(a, b)
			}
			for range 2 {
				l := ledger.New("uplink", a.Observed, devices)
				x := locate.New(l, topology.Build(l), locate.Options{MaxSkew: time.Minute})
				for _, query := range []string{i.MAC.String(), "198.51.100.1"} {
					got := x.Locate(query)
					p, ok := got.Attachment()
					if got.Confidence != locate.Device || got.Interface != i.Name || ok != tc.want || ok && (p.Device != "b" || p.Interface != "GE1/0/2") {
						t.Errorf("unexpected device attachment: %+v", got)
					}
				}
				if tc.name == "untimed" || tc.name == "expired" {
					unbounded := locate.New(l, topology.Build(l), locate.Options{})
					if _, ok := unbounded.Locate(i.MAC.String()).Attachment(); !ok {
						t.Error("zero MaxSkew should disable time checks")
					}
				}
				slices.Reverse(devices)
				slices.Reverse(a.Neighbors)
				slices.Reverse(b.Neighbors)
			}
		})
	}
}

func TestDeviceOwnerScopeAndTime(t *testing.T) {
	t.Parallel()
	for _, vrf := range []string{"default", "blue"} {
		a := sw("a", "192.0.2.1", "0200-0000-0001")
		b := sw("b", "192.0.2.2", "0200-0000-0002")
		i := port(a, "GE1/0/1", true)
		i.VRF = vrf
		i.MAC = mac("0200-0000-0011")
		ip := netip.MustParseAddr("198.51.100.1")
		i.Addresses = []swtele.IfAddr{{Prefix: netip.PrefixFrom(ip, 24)}}
		j := port(b, "GE1/0/2", true)
		j.VRF = vrf
		b.L3.ARP = []swtele.ARPEntry{{IP: ip, MAC: i.MAC, VRF: vrf}, {IP: ip, MAC: i.MAC, Interface: j.Name}}
		a.Neighbors = []swtele.Neighbor{{LocalPort: i.Name, System: "b", Port: j.Name}}
		b.Neighbors = []swtele.Neighbor{{LocalPort: j.Name, System: "a", Port: i.Name}}
		for _, d := range []*swtele.Device{a, b} {
			d.Observe(swtele.DimNeighbors, evidence.StatusComplete)
			d.Collect(swtele.DimNeighbors, a.Observed)
		}
		for _, dim := range []evidence.Dimension{swtele.DimAddresses, swtele.DimInterfaces} {
			a.Collect(dim, a.Observed.Add(-time.Minute))
			l := ledger.New("scope", a.Observed, []*swtele.Device{a, b})
			x := locate.New(l, topology.Build(l), locate.Options{MaxSkew: time.Minute, VRF: vrf})
			for query, source := range map[string]evidence.Dimension{ip.String(): swtele.DimAddresses, i.MAC.String(): swtele.DimInterfaces} {
				got := x.Locate(query)
				_, ok := got.Attachment()
				if got.Confidence != locate.Device || len(got.Owners) != 1 || got.Owners[0].VRF != vrf || ok != (dim == source) {
					t.Errorf("%s queried with only %s in %s: %+v", query, dim, vrf, got)
				}
			}
			delete(a.Collected, dim)
		}
	}
}

func TestDefaultVRFSightingExcludesOtherOwners(t *testing.T) {
	t.Parallel()
	base := fleet()
	core := base.Device("core")
	core.Interfaces.Get("Vlan10").VRF = "default"
	first := core.L3.ARP[0]
	explicit := first
	explicit.VRF = "default"
	core.L3.ARP = []swtele.ARPEntry{first, explicit}
	other := base.Device("access").Interfaces.Ensure("Vlan10")
	other.VRF = "blue"
	other.Addresses = []swtele.IfAddr{{Prefix: netip.PrefixFrom(first.IP, 32)}}
	l := ledger.New("scope", base.At, base.Devices())
	g := topology.Build(l)
	if got := locate.New(l, g, locate.Options{}).Locate(first.IP.String()); got.Confidence != locate.Ambiguous {
		t.Errorf("unfiltered address did not expose conflicting ownership: %s", got.Confidence)
	}
	scoped := locate.New(l, g, locate.Options{VRF: "default"})
	if got := scoped.Locate(first.IP.String()); got.Confidence != locate.Exact || len(got.Bindings) != 2 {
		t.Errorf("unexpected scoped location: %+v", got)
	}
	if rows := scoped.Sightings(); len(rows) != 1 || rows[0].VRF != "" || rows[0].IP != first.IP {
		t.Errorf("expected a single default-domain sighting: %+v", rows)
	}
}
