package overlay_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/overlay"
	"github.com/gatework/swtele/topology"
)

func TestEndpointHistoryJoinsOnlyMatchingNetwork(t *testing.T) {
	t.Parallel()
	at := time.Unix(1, 0)
	ip := netip.MustParseAddr("198.51.100.7")
	mac := swtele.MAC{2, 0, 0, 0, 0, 1}
	d := swtele.New(device.Device{Name: "edge", Mgmt: netip.MustParseAddr("192.0.2.1")}, at)
	d.L3.ARP = []swtele.ARPEntry{{IP: ip, MAC: mac, VLAN: 10, VRF: "blue"}}
	d.L2.MACs = []swtele.MACEntry{{MAC: mac, Port: "Eth1/1", VLAN: 10, Kind: swtele.MACDynamic}}
	d.Interfaces.Ensure("Eth1/1").Switching = &swtele.Switchport{Mode: swtele.ModeAccess}
	for _, dim := range []evidence.Dimension{swtele.DimARP, swtele.DimMAC, swtele.DimNeighbors, swtele.DimInterfaces} {
		d.Collect(dim, at)
		d.Observe(dim, evidence.StatusComplete)
	}
	l := ledger.New("", at, []*swtele.Device{d})
	ev := overlay.Evidence{Device: netip.MustParseAddr("192.0.2.2"), Status: evidence.StatusComplete, At: at}
	session := func(vrf string, vlan int, mac string) overlay.Binding {
		return overlay.Binding{Evidence: ev, VRF: vrf, VLAN: vlan, VRFAt: at, IP: ip, MAC: mac, AP: vrf}
	}
	rows := func(entries ...overlay.Binding) []locate.Sighting {
		t.Helper()
		got, err := overlay.EndpointObservations(t.Context(), l, topology.Build(l), locate.Options{MaxSkew: time.Minute}, []overlay.Snapshot{{Kind: overlay.Wireless, Origin: "one", Bindings: entries}})
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	other := swtele.MAC{2, 0, 0, 0, 0, 2}
	got := rows(session("red", 10, mac.String()), session("blue", 10, mac.String()), session("blue", 20, other.String()))
	if len(got) != 3 || got[0].VRF != "blue" || got[0].Mgmt == "" || len(got[0].Associations) != 1 || got[0].Associations[0].AP != "blue" || got[1].VLAN != 20 || got[1].MAC != other || got[2].VRF != "red" || got[2].Mgmt != "" {
		t.Fatalf("cross-network join lost or mixed rows: %+v", got)
	}
	got = rows(session("blue", 10, other.String()))
	if len(got) != 2 || got[0].Confidence != locate.Ambiguous || got[1].Confidence != locate.Ambiguous {
		t.Fatalf("same-network conflict: %+v", got)
	}
}

func TestPartialFabricPortDoesNotEstablishAttachment(t *testing.T) {
	t.Parallel()
	s := fabricPair(time.Unix(1, 0))
	s.VTEPs = s.VTEPs[:1]
	s.Bindings = s.Bindings[:2]
	s.Bindings[1].Status = evidence.StatusPartial
	r := s.Lookup(s.Bindings[0].IP, overlay.Scope{}, time.Minute)
	if len(r.Matches) != 1 || len(r.Matches[0].Ports) != 1 {
		t.Fatalf("positive evidence lost: %+v", r)
	}
	if got, _ := overlay.AttachmentLevel(&locate.Location{Confidence: locate.Unknown}, &r, nil, time.Minute); got == "leaf_port" {
		t.Fatal("partial local observation confirmed a leaf port")
	}
}
