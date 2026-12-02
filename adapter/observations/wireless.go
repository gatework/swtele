package observations

import (
	"net/netip"

	"github.com/gatework/netops/capture"
	"github.com/gatework/wireless/vendors/h3c"

	"github.com/gatework/swtele/overlay"
)

func addWireless(s *overlay.Snapshot, c capture.Capture) {
	v := h3c.New(h3c.Options{})
	snap := v.ForCapture(c).Decode(c)
	clients, aps := snap.Clients, snap.AccessPoints
	ce := overlay.Evidence{Device: c.Host, Dimension: clients.Dimension, At: clients.ObservedAt.UTC(), Status: clients.Status}
	ae := overlay.Evidence{Device: c.Host, Dimension: aps.Dimension, At: aps.ObservedAt.UTC(), Status: aps.Status}
	s.Evidence = append(s.Evidence, ce, ae)
	for _, client := range clients.Facts {
		if client.MAC.IsZero() || !client.MAC.Unicast() {
			continue
		}
		b := overlay.Binding{Evidence: ce, Scope: overlay.Scope{Origin: s.Origin, VLAN: client.VLAN}, MAC: client.MAC.String(), Local: true,
			AP: client.APName, SSID: client.SSID, Radio: client.RadioID}
		if !client.BSSID.IsZero() {
			b.BSSID = client.BSSID.String()
		}
		for _, ip := range []netip.Addr{client.IPv4, client.IPv6} {
			if ip.IsValid() && !ip.IsUnspecified() {
				b.IP = ip.Unmap()
				s.Bindings = append(s.Bindings, b)
			}
		}
		if !b.IP.IsValid() {
			s.Bindings = append(s.Bindings, b)
		}
	}
	for _, ap := range aps.Facts {
		r := overlay.AccessPoint{Evidence: ae, Name: ap.Name, State: string(ap.State), IP: ap.IP}
		if !ap.MAC.IsZero() {
			r.MAC = ap.MAC.String()
		}
		s.APs = append(s.APs, r)
	}
}
