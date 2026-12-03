package query

import (
	"cmp"
	"net/netip"
	"slices"

	"github.com/gatework/swtele"
)

// RoutePublisher identifies an explicitly reported OSPF advertising router.
// A router ID can differ from the IP addresses assigned to its interfaces.
type RoutePublisher struct {
	RouterID netip.Addr   `json:"router_id"`
	Owners   []RouteOwner `json:"owners,omitempty"`
}

func (r *routeQuery) publisher(vrf string, proto swtele.Protocol, hop swtele.NextHop, win observationWindow) *RoutePublisher {
	if proto != swtele.ProtoOSPF || !hop.AdvertisingRouter.Is4() {
		return nil
	}
	publisher := &RoutePublisher{RouterID: hop.AdvertisingRouter}
	for _, p := range r.device.L3.Peers {
		id, err := netip.ParseAddr(p.RouterID)
		if err != nil || id != publisher.RouterID || p.Proto != proto || !p.Address.IsValid() ||
			!r.egressPeer(p, cmp.Or(vrf, "default"), p.Interface, p.Address, win) {
			continue
		}
		w, ok := win.evidence(r.skew, r.device, swtele.DimOSPF)
		if !ok {
			continue
		}
		if p.VRF == "" && vrf != "" && vrf != "default" {
			if w, ok = w.evidence(r.skew, r.device, swtele.DimAddresses); !ok {
				continue
			}
		}
		var ports []RoutePort
		if p.Interface != "" {
			ports, _ = r.egress(vrf, p.Address, p.Interface, w)
		}
		peer := r.egressEvidence(vrf, p.Interface, p.Address, w, ports)
		for _, o := range peer.Owners {
			if !slices.Contains(publisher.Owners, o) {
				publisher.Owners = append(publisher.Owners, o)
			}
		}
	}
	return publisher
}
