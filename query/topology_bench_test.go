package query_test

import (
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/query"
	"github.com/gatework/swtele/topology"
)

// Every eighth port has a reciprocal uplink. Each other port has a
// station neighbor and a distinct endpoint in both the ARP and MAC tables.
func topologyFleet(ports int) *ledger.Ledger {
	at := time.Unix(1, 0)
	access := swtele.New(device.Device{Name: "access", Mgmt: netip.MustParseAddr("192.0.2.1")}, at)
	core := swtele.New(device.Device{Name: "core", Mgmt: netip.MustParseAddr("192.0.2.2")}, at)
	access.Observe(swtele.DimNeighbors, evidence.StatusComplete)
	for p := range ports {
		name := "Ethernet1/" + strconv.Itoa(p+1)
		i := access.Interfaces.Ensure(name)
		i.Kind, i.Oper = swtele.KindPhysical, swtele.StateUp
		if p%8 == 0 {
			remote := core.Interfaces.Ensure(name)
			remote.Kind, remote.Oper = swtele.KindPhysical, swtele.StateUp
			access.Neighbors = append(access.Neighbors, swtele.Neighbor{LocalPort: name, Port: name, Protocol: "lldp", System: "core"})
			core.Neighbors = append(core.Neighbors, swtele.Neighbor{LocalPort: name, Port: name, Protocol: "lldp", System: "access"})
			continue
		}
		ip := [4]byte{198, 51, 100, byte(p%254 + 1)}
		if p >= 254 {
			ip[0], ip[1], ip[2] = 203, 0, 113
		}
		mac := swtele.MAC{2, 0, 0, 0, byte(p >> 8), byte(p)}
		access.Neighbors = append(access.Neighbors, swtele.Neighbor{
			LocalPort: name, Port: "eth0", Protocol: "lldp", System: "station-" + strconv.Itoa(p), Capabilities: []string{"Station"},
		})
		core.L3.ARP = append(core.L3.ARP, swtele.ARPEntry{IP: netip.AddrFrom4(ip), MAC: mac})
		access.L2.MACs = append(access.L2.MACs, swtele.MACEntry{MAC: mac, Kind: swtele.MACDynamic, Port: name})
	}
	return ledger.New("synthetic", at, []*swtele.Device{access, core})
}

func BenchmarkTopologyQueries(b *testing.B) {
	for _, ports := range []int{48, 384} {
		b.Run(strconv.Itoa(ports), func(b *testing.B) {
			l := topologyFleet(ports)
			g := topology.Build(l)
			c := query.Context{Ledger: l, Graph: g}
			loc := locate.New(l, g, locate.Options{})
			devs := l.Devices()
			if len(g.Links) != ports || len(c.Ports(devs)) != ports+ports/8 || len(loc.Sightings()) != ports-ports/8 {
				b.Fatal("fixture links, ports or endpoint sightings are incomplete")
			}
			b.Run("Build", func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					topology.Build(l)
				}
			})
			b.Run("Ports", func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					c.Ports(devs)
				}
			})
			b.Run("Sightings", func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					loc.Sightings()
				}
			})
		})
	}
}
