package locate_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/topology"
)

func TestVPCCandidate(t *testing.T) {
	t.Parallel()
	at := time.Unix(0, 0).UTC()
	shared := netip.MustParsePrefix("198.51.100.10/32")
	makeLeaf := func(name, mgmt string) *swtele.Device {
		d := sw(name, mgmt, "0000.0000.0000")
		d.Observe(swtele.DimNeighbors, evidence.StatusComplete)
		d.Observe(swtele.DimMAC, evidence.StatusComplete)
		d.L2.MACs = []swtele.MACEntry{{Port: "Po7", MAC: mac("0200.0000.0011"), Kind: swtele.MACDynamic, VLAN: 10}}
		d.Config = &swtele.DeviceConfig{
			At: at.Add(-time.Hour), VPCDomain: "40",
			Ports: map[string]*swtele.PortConfig{
				"port-channel7": {VPC: "34"},
				"loopback1":     {Addresses: []netip.Prefix{shared}},
			},
		}
		return d
	}
	for _, tc := range []struct {
		name string
		edit func(a, b *swtele.Device)
		want bool
	}{
		{name: "shared configured loopback", want: true},
		{name: "different local port channel numbers", edit: func(_, b *swtele.Device) {
			b.L2.MACs[0].Port = "Po11"
			b.Config.Ports["port-channel11"] = &swtele.PortConfig{VPC: "34"}
			delete(b.Config.Ports, "port-channel7")
		}, want: true},
		{name: "same domain and member alone", edit: func(_, b *swtele.Device) { delete(b.Config.Ports, "loopback1") }},
		{name: "different loopback VRF", edit: func(_, b *swtele.Device) { b.Config.Port("Lo1").VRF = "other" }},
		{name: "same port name without member ID", edit: func(_, b *swtele.Device) { b.Config.Port("Po7").VPC = "" }},
		{name: "peer link cannot be a member", edit: func(a, b *swtele.Device) {
			a.Config.Port("Po7").VPC, b.Config.Port("Po7").VPC = "peer-link", "peer-link"
		}},
		{name: "different domain", edit: func(_, b *swtele.Device) { b.Config.VPCDomain = "41" }},
		{name: "different sites", edit: func(_, b *swtele.Device) { b.Identity.Site = "other" }},
		{name: "different VLANs", edit: func(_, b *swtele.Device) { b.L2.MACs[0].VLAN = 11 }},
		{name: "different forwarding windows", edit: func(_, b *swtele.Device) { b.Observed = at.Add(time.Hour) }},
		{name: "future configuration", edit: func(_, b *swtele.Device) { b.Config.At = at.Add(time.Hour) }},
		{name: "third terminal port", edit: func(a, _ *swtele.Device) {
			entry := a.L2.MACs[0]
			entry.Port = "Po12"
			a.L2.MACs = append(a.L2.MACs, entry)
		}},
		{name: "reciprocal configured peer link", edit: func(a, b *swtele.Device) {
			delete(b.Config.Ports, "loopback1")
			for _, d := range []*swtele.Device{a, b} {
				d.Config.Ports["Po99"] = &swtele.PortConfig{VPC: "peer-link"}
				d.Config.Ports["Ethernet1/1"] = &swtele.PortConfig{Aggregate: "port-channel99"}
			}
			a.Neighbors = []swtele.Neighbor{{LocalPort: "Eth1/1", System: b.Name(), Port: "Eth1/1"}}
			b.Neighbors = []swtele.Neighbor{{LocalPort: "Eth1/1", System: a.Name(), Port: "Eth1/1"}}
		}, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := makeLeaf("leaf-a", "192.0.2.1")
			b := makeLeaf("leaf-b", "192.0.2.2")
			if tc.edit != nil {
				tc.edit(a, b)
			}
			for _, d := range []*swtele.Device{a, b} {
				d.Collect(swtele.DimMAC, d.Observed)
				d.Collect(swtele.DimNeighbors, d.Observed)
			}
			l := ledger.New("test", at, []*swtele.Device{a, b})
			got := locate.New(l, topology.Build(l), locate.Options{MaxSkew: 30 * time.Minute}).Locate("0200.0000.0011")
			if got.Confidence != locate.Ambiguous || len(got.Access) < 2 || (got.VPC != nil) != tc.want {
				t.Fatalf("location %+v", got)
			}
			if v := got.VPC; v != nil {
				if v.Domain != "40" || v.ID != "34" || len(v.Members) != 2 || !v.Members[0].ConfiguredAt.Equal(at.Add(-time.Hour)) {
					t.Errorf("configured vPC %+v", v)
				}
				if !v.PeerLink && v.SharedLoopback != shared.Addr() {
					t.Errorf("missing independent peer evidence %+v", v)
				}
			}
		})
	}
}
