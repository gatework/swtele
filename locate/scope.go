package locate

import (
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
)

// Binding identifies the observer and network of an IP–MAC association.
type Binding struct {
	IP         netip.Addr `json:"ip,omitzero"`
	Mgmt       string     `json:"mgmt"`
	MAC        swtele.MAC `json:"mac"`
	Site       string     `json:"site,omitempty"`
	VRF        string     `json:"vrf,omitempty"`
	VLAN       int        `json:"vlan,omitempty"`
	Interface  string     `json:"interface,omitempty"`
	ObservedAt time.Time  `json:"observed_at,omitzero"`
}

// AddressOwner preserves overlapping interface or management addresses.
type AddressOwner struct {
	Mgmt      string `json:"mgmt"`
	Interface string `json:"interface,omitempty"`
	VRF       string `json:"vrf,omitempty"`
}

func (x *Locator) matches(r ledger.ARPRef) bool {
	o := x.options
	if o.Site != "" && r.Device.Identity.Site != o.Site || o.VLAN != 0 && r.Entry.VLAN != o.VLAN {
		return false
	}
	return matchesVRF(o.VRF, arpVRF(r))
}

func matchesVRF(requested, observed string) bool {
	return requested == "" || requested == observed || requested == "default" && observed == ""
}

func arpVRF(r ledger.ARPRef) string {
	if r.Entry.VRF == "default" {
		return ""
	}
	if r.Entry.VRF != "" {
		return r.Entry.VRF
	}
	if i := r.Device.Interfaces.Get(r.Entry.Interface); i != nil {
		return i.VRF
	}
	return ""
}

func (x *Locator) portInScope(r ledger.MACRef, l *Location) bool {
	o := x.options
	if o.Site != "" && r.Device.Identity.Site != o.Site || o.VLAN != 0 && r.Entry.VLAN != o.VLAN {
		return false
	}
	for _, b := range l.Bindings {
		if b.Site != "" && b.Site != r.Device.Identity.Site || b.VLAN != 0 && b.VLAN != r.Entry.VLAN {
			return false
		}
	}
	// A bare FDB entry identifies a VLAN, but has no VRF. A selected ARP
	// binding or the local SVI must establish that routing domain.
	if o.VRF != "" && len(l.Bindings) == 0 {
		svi := r.Device.Interfaces.Get("vlan" + strconv.Itoa(r.Entry.VLAN))
		return r.Entry.VLAN > 0 && svi != nil && matchesVRF(o.VRF, svi.VRF)
	}
	return true
}

func (x *Locator) ownedAddress(l *Location) bool {
	var owner *swtele.Device
	for _, d := range x.l.AddressOwners(l.IP) {
		if x.options.Site != "" && x.options.Site != d.Identity.Site {
			continue
		}
		before := len(l.Owners)
		for _, i := range d.Interfaces.All() {
			if x.ownedInterface(i) && hasAddr(i, l.IP) {
				l.Owners = append(l.Owners, AddressOwner{d.Identity.Mgmt.String(), i.Name, i.VRF})
			}
		}
		if before == len(l.Owners) && d.Identity.Mgmt.Unmap() == l.IP && x.options.VRF == "" && x.options.VLAN == 0 {
			l.Owners = append(l.Owners, AddressOwner{Mgmt: d.Identity.Mgmt.String()})
		}
		if before != len(l.Owners) {
			owner = d
		}
	}
	switch len(l.Owners) {
	case 0:
		return false
	case 1:
		x.device(l, owner)
	default:
		l.Confidence = Ambiguous
		l.Notes = append(l.Notes, "多个接口或设备拥有此地址")
	}
	return true
}

func bindingOf(r ledger.ARPRef) Binding {
	return Binding{IP: r.Entry.IP, Mgmt: r.Device.Identity.Mgmt.String(), MAC: r.Entry.MAC, Site: r.Device.Identity.Site, VRF: arpVRF(r), VLAN: r.Entry.VLAN, Interface: r.Entry.Interface, ObservedAt: r.Device.CollectedAt(swtele.DimARP)}
}

// A MAC may legitimately have several IPs in the same broadcast domain.
func (x *Locator) resolveMAC(l *Location) {
	type domain struct {
		site, vrf string
		vlan      int
	}
	networks := map[domain]bool{}
	addrs := map[netip.Addr]bool{}
	for _, r := range x.l.ARPByMAC(l.MAC) {
		if !x.matches(r) || r.Entry.Incomplete {
			continue
		}
		b := bindingOf(r)
		l.Bindings = append(l.Bindings, b)
		networks[domain{b.Site, b.VRF, b.VLAN}] = true
		addrs[b.IP] = true
		x.addGateway(l, r)
	}
	if len(addrs) == 1 {
		l.IP = l.Bindings[0].IP
	}
	if len(networks) > 1 {
		l.Confidence = Ambiguous
		l.Notes = append(l.Notes, "多个网络范围学习到同一 MAC，请指定站点、VRF 或 VLAN")
	}
}

func (x *Locator) ownedMAC(l *Location) bool {
	owners := x.macOwners(l.MAC)
	if len(owners) == 0 {
		return false
	}
	if len(owners) == 1 {
		l.Owners = []AddressOwner{{Mgmt: owners[0].Identity.Mgmt.String()}}
		x.device(l, owners[0])
		l.Owners[0].Interface = l.Interface
		return true
	}
	l.Confidence = Ambiguous
	for _, d := range owners {
		l.Owners = append(l.Owners, AddressOwner{Mgmt: d.Identity.Mgmt.String()})
	}
	l.Notes = append(l.Notes, "多台网络设备同时拥有该 MAC")
	return true
}

func (x *Locator) macOwners(mac swtele.MAC) []*swtele.Device {
	return slices.DeleteFunc(x.l.Owners(mac), func(d *swtele.Device) bool {
		if x.options.Site != "" && d.Identity.Site != x.options.Site {
			return true
		}
		return (x.options.VRF != "" || x.options.VLAN != 0) && !slices.ContainsFunc(d.Interfaces.All(), func(i *swtele.Interface) bool {
			return i.MAC == mac && x.ownedInterface(i)
		})
	})
}

// A device may answer ARP on behalf of another host. Its MAC identifies the
// respondent, while ownership of the queried IP requires an address record.
func (x *Locator) managedRespondent(mac swtele.MAC, site string) bool {
	scoped := *x
	if scoped.options.Site == "" {
		scoped.options.Site = site
	}
	return len(scoped.macOwners(mac)) != 0
}

func (x *Locator) checkOwnedIP(l *Location) {
	if l.Confidence != Device {
		return
	}
	owner := l.Owners[0]
	d := x.l.Device(owner.Mgmt)
	for _, r := range x.l.ARP(l.IP) {
		if !x.matches(r) || r.Entry.Incomplete || r.Entry.MAC.IsZero() {
			continue
		}
		b := bindingOf(r)
		l.Bindings = append(l.Bindings, b)
		if b.VRF != owner.VRF || d.Identity.Site != "" && b.Site != "" && d.Identity.Site != b.Site || !l.MAC.IsZero() && l.MAC != b.MAC {
			l.Confidence = Ambiguous
		}
	}
	if l.Confidence == Ambiguous {
		l.Access = nil
		l.Notes = append(l.Notes, "接口归属与 ARP 中的作用域或 MAC 不一致")
	}
}

func (x *Locator) ownedInterface(i *swtele.Interface) bool {
	if !matchesVRF(x.options.VRF, i.VRF) {
		return false
	}
	if x.options.VLAN == 0 {
		return true
	}
	return i.Key() == "vlan"+strconv.Itoa(x.options.VLAN) || i.Switching != nil && i.Switching.PVID.Or(0) == x.options.VLAN
}
