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
	return requested == "" || vrfKey(requested) == vrfKey(observed)
}

// Only filters treat the empty spelling as a wildcard.
func vrfKey(vrf string) string {
	if vrf == "default" {
		return ""
	}
	return vrf
}

func arpVRF(r ledger.ARPRef) string {
	if r.Entry.VRF != "" {
		return vrfKey(r.Entry.VRF)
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
		x.device(l, owner, owner.Interfaces.Get(l.Owners[0].Interface), owner.CollectedAt(swtele.DimAddresses))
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
		networks[domain{b.Site, vrfKey(b.VRF), b.VLAN}] = true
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
		owner := owners[0]
		match := x.macInterface(l, owner)
		x.device(l, owner, match, owner.CollectedAt(swtele.DimInterfaces))
		l.Owners = []AddressOwner{{Mgmt: owner.Identity.Mgmt.String(), Interface: l.Interface}}
		if match != nil {
			l.Owners[0].VRF = match.VRF
		}
		return true
	}
	l.Confidence = Ambiguous
	for _, d := range owners {
		l.Owners = append(l.Owners, AddressOwner{Mgmt: d.Identity.Mgmt.String()})
	}
	l.Notes = append(l.Notes, "多台网络设备同时拥有该 MAC")
	return true
}

// An IP inferred from ARP may be stale or proxied. It cannot identify
// the interface owning the queried MAC, even on the same device.
func (x *Locator) macInterface(l *Location, owner *swtele.Device) *swtele.Interface {
	var match *swtele.Interface
	multiple := false
	for _, i := range owner.Interfaces.All() {
		if !x.ownedInterface(i) {
			continue
		}
		if i.MAC == l.MAC {
			multiple = match != nil
			match = i
		} else if !i.MAC.IsZero() && l.IP.IsValid() && hasAddr(i, l.IP) {
			l.IP = netip.Addr{}
			l.Notes = append(l.Notes, "ARP 关联的 IP 属于本设备上其他 MAC 的接口，仅保留绑定记录")
		}
	}
	if multiple {
		l.Notes = append(l.Notes, "本设备多个接口使用该 MAC，无法确认唯一接口")
		return nil
	}
	return match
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
		if vrfKey(b.VRF) != vrfKey(owner.VRF) || d.Identity.Site != "" && b.Site != "" && d.Identity.Site != b.Site || !l.MAC.IsZero() && l.MAC != b.MAC {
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

// ConflictingMACs lists the distinct unicast respondents when narrowing an
// IP by site, VRF and VLAN cannot resolve it. An owner or a second scope
// instead needs explicit disambiguation. No respondent is selected as owner.
func (l Location) ConflictingMACs() []string {
	if l.Confidence != Ambiguous || !l.IP.IsValid() || !l.MAC.IsZero() || len(l.Owners) != 0 || len(l.Bindings) < 2 {
		return nil
	}
	first := l.Bindings[0]
	var macs []string
	for _, b := range l.Bindings {
		if b.IP != l.IP || b.MAC.IsZero() || b.MAC.Multicast() || b.Site != first.Site || vrfKey(b.VRF) != vrfKey(first.VRF) || b.VLAN != first.VLAN {
			return nil
		}
		macs = append(macs, b.MAC.String())
	}
	slices.Sort(macs)
	macs = slices.Compact(macs)
	if len(macs) < 2 {
		return nil
	}
	return macs
}
