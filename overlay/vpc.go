package overlay

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/locate"
)

// VPCProof identifies a working multi-chassis bundle and the interval
// containing the Fabric observations used to establish it.
type VPCProof struct {
	Domain int       `json:"domain"`
	ID     int       `json:"id"`
	From   time.Time `json:"from"`
	Until  time.Time `json:"until"`
}

func (proof *VPCProof) include(skew time.Duration, times ...time.Time) bool {
	for _, at := range times {
		if at.IsZero() {
			return false
		}
		if proof.From.IsZero() || at.Before(proof.From) {
			proof.From = at
		}
		if proof.Until.IsZero() || at.After(proof.Until) {
			proof.Until = at
		}
	}
	return skew == 0 || proof.Until.Sub(proof.From) <= skew
}

func (proof *VPCProof) binding(b Binding, skew time.Duration) bool {
	return b.Status.Complete() && !strings.Contains(b.Flags, "Dup") && !strings.Contains(b.Flags, "PF") &&
		proof.include(skew, b.At) && (b.VNI == 0 || proof.include(skew, b.VNIAt)) && (b.VRF == "" || proof.include(skew, b.VRFAt))
}

func proveVPC(m *Match, s *Snapshot, skew time.Duration) *VPCProof {
	var proof VPCProof
	if len(m.Owners) != 2 || !proof.binding(m.Binding, skew) || m.VNI == 0 {
		return nil
	}
	ports := map[netip.Addr]string{}
	for _, p := range m.Ports {
		name := swtele.InterfaceKey(p.Port)
		if name == "" || !proof.binding(p, skew) || p.VRF != m.VRF || p.VNI != m.VNI || (ports[p.Device] != "" && ports[p.Device] != name) {
			return nil
		}
		ports[p.Device] = name
	}
	if !proof.owners(m.Owners, m.Remote, s.VTEPs, ports, skew) {
		return nil
	}
	for _, p := range s.Peers {
		if p.Device == m.Device && p.Address == m.Remote && p.Status.Complete() && strings.EqualFold(p.State, "up") {
			w := proof
			if w.include(skew, p.At) {
				return &w
			}
		}
	}
	return nil
}

func (proof *VPCProof) owners(owners []netip.Addr, remote netip.Addr, vteps []VTEP, ports map[netip.Addr]string, skew time.Duration) bool {
	var primary netip.Addr
	for _, host := range owners {
		found := false
		for _, v := range vteps {
			if v.Device != host || v.Address != remote {
				continue
			}
			if found || !v.Status.Complete() || !v.Primary.IsValid() || v.Primary == remote || v.Primary == primary ||
				!v.PeerOK || v.Domain <= 0 || (proof.Domain != 0 && proof.Domain != v.Domain) || !proof.include(skew, v.At, v.VPCAt) {
				return false
			}
			id := memberID(v.Members, ports[host])
			if id == 0 || (proof.ID != 0 && proof.ID != id) {
				return false
			}
			proof.Domain, proof.ID, primary, found = v.Domain, id, v.Primary, true
		}
		if !found {
			return false
		}
	}
	return true
}

func memberID(members []VPCMember, port string) int {
	i := slices.IndexFunc(members, func(m VPCMember) bool { return port != "" && swtele.InterfaceKey(m.Port) == port })
	if i < 0 || members[i].ID <= 0 {
		return 0
	}
	id := members[i].ID
	for _, m := range members {
		if (swtele.InterfaceKey(m.Port) == port) != (m.ID == id) {
			return 0
		}
	}
	return id
}

// ConfirmsDualHoming reports whether one operational Fabric bundle accounts
// for the entire result and all the wired observations of this endpoint.
func (r Result) ConfirmsDualHoming(l locate.Location, skew time.Duration) bool {
	if r.Ambiguous || len(l.Candidates) > 0 || len(l.Owners) > 0 || l.Confidence == locate.Device || (l.Confidence == locate.Ambiguous && len(l.Access) != 2) {
		return false
	}
	first := slices.IndexFunc(r.Matches, func(m Match) bool { return m.DualHomed && m.VPC != nil })
	if first < 0 {
		return false
	}
	pair := r.Matches[first]
	if !l.MAC.IsZero() && l.MAC.String() != pair.MAC {
		return false
	}
	window := *pair.VPC
	if c := l.VPC; c != nil && (strconv.Itoa(window.Domain) != c.Domain || strconv.Itoa(window.ID) != c.ID) {
		return false
	}
	ports := map[netip.Addr]Binding{}
	for _, p := range pair.Ports {
		ports[p.Device] = p
	}
	if len(ports) != 2 {
		return false
	}
	vlans := map[netip.Addr]int{}
	for _, m := range r.Matches {
		if !window.matches(pair.Binding, m, l.IP, ports, vlans, skew) {
			return false
		}
	}
	for _, b := range l.Bindings {
		mgmt, err := netip.ParseAddr(b.Mgmt)
		if err != nil || b.MAC.String() != pair.MAC || (l.IP.IsValid() && b.IP != l.IP) || b.VLAN == 0 || b.VLAN != vlans[mgmt] ||
			(b.VRF != pair.VRF && !(b.VRF == "" && pair.VRF == "default")) || !window.include(skew, b.ObservedAt) {
			return false
		}
	}
	for _, p := range l.Access {
		mgmt, err := netip.ParseAddr(p.Mgmt)
		owner := ports[mgmt]
		if err != nil || owner.Port == "" || swtele.InterfaceKey(owner.Port) != swtele.InterfaceKey(p.Interface) ||
			owner.VLAN != p.VLAN || !window.include(skew, p.ObservedAt, p.RoleObservedAt) {
			return false
		}
	}
	return true
}

// A VLAN is local to the reporting device. Preserve the observer's mapping
// for the comparison with the wired ARP and forwarding tables.
func (proof *VPCProof) matches(pair Binding, m Match, ip netip.Addr, ports map[netip.Addr]Binding, vlans map[netip.Addr]int, skew time.Duration) bool {
	if m.Kind != Fabric || len(m.Gaps) != 0 || !sameDomain(pair, m.Binding) || m.VNI != pair.VNI || m.VRF != pair.VRF || m.MAC != pair.MAC ||
		(ip.IsValid() && m.IP.IsValid() && ip != m.IP) || !proof.binding(m.Binding, skew) {
		return false
	}
	if m.Remote.IsValid() && m.Remote != pair.Remote || m.Local && ports[m.Device].Port == "" {
		return false
	}
	if c := m.VPC; c != nil && (c.Domain != proof.Domain || c.ID != proof.ID || !proof.include(skew, c.From, c.Until)) {
		return false
	}
	if v := vlans[m.Device]; v != 0 && v != m.VLAN {
		return false
	}
	vlans[m.Device] = m.VLAN
	for _, p := range m.Ports {
		owner := ports[p.Device]
		if owner.Port == "" || !p.Local || p.MAC != pair.MAC || p.VNI != pair.VNI || p.VRF != pair.VRF ||
			swtele.InterfaceKey(p.Port) != swtele.InterfaceKey(owner.Port) || p.VLAN != owner.VLAN || !proof.binding(p, skew) {
			return false
		}
		vlans[p.Device] = p.VLAN
	}
	return true
}
