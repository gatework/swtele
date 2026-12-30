package locate

import (
	"net/netip"

	"github.com/gatework/swtele"
)

// VirtualAddresses returns IPv4 redundancy protocol hints from a single
// gateway's ARP table. They identify neither the active router nor a route.
func (g Gateway) VirtualAddresses(rows []swtele.ARPEntry) map[string]string {
	if g.VLAN <= 0 || g.Interface == "" {
		return nil
	}
	port := swtele.InterfaceKey(g.Interface)
	claims := map[netip.Addr]swtele.MAC{}
	for _, row := range rows {
		if row.VLAN != g.VLAN || vrfKey(row.VRF) != vrfKey(g.VRF) || swtele.InterfaceKey(row.Interface) != port || !row.IP.Is4() || !row.IP.IsGlobalUnicast() {
			continue
		}
		old, seen := claims[row.IP]
		if row.Incomplete || seen && old != row.MAC {
			claims[row.IP] = swtele.MAC{}
			continue
		}
		claims[row.IP] = row.MAC
	}
	out := map[string]string{}
	for ip, mac := range claims {
		protocol := virtualProtocol(mac)
		// VRRP's IPv6 prefix and reserved VRID zero cannot attest an IPv4 VIP.
		if protocol == "" || protocol == "vrrp" && (mac[4] != 1 || mac[5] == 0) {
			continue
		}
		out[ip.String()] = protocol
	}
	return out
}
