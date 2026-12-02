package ledger

import (
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/gatework/netops/device"

	"github.com/gatework/swtele"
)

// Most identifiers have a single owner. Remember collisions without
// allocating a slice for each unique interface MAC.
type claim struct {
	first *swtele.Device
	other []*swtele.Device
}

func (c claim) unique() *swtele.Device {
	if len(c.other) > 0 {
		return nil
	}
	return c.first
}

func (c claim) contains(d *swtele.Device) bool {
	return c.first == d || slices.Contains(c.other, d)
}

type claims[K comparable] map[K]claim

func (m claims[K]) add(k K, d *swtele.Device) {
	c := m[k]
	switch {
	case c.first == nil:
		c.first = d
	case c.contains(d):
		return
	default:
		// A scoped resolver can share the original claim after maps.Clone.
		c.other = append(slices.Clip(c.other), d)
	}
	m[k] = c
}

type neighborIdentities struct {
	names     claims[string]
	qualified map[string]bool // short labels for which a DNS domain is recorded
	macs      claims[swtele.MAC]
	addresses claims[netip.Addr]
}

func newNeighborIdentities() neighborIdentities {
	return neighborIdentities{
		names: claims[string]{}, qualified: map[string]bool{},
		macs: claims[swtele.MAC]{}, addresses: claims[netip.Addr]{},
	}
}

func (ids neighborIdentities) addName(name string, d *swtele.Device) {
	full := swtele.HostnameKey(name)
	if full == "" {
		return
	}
	ids.names.add(full, d)
	if short, _, ok := strings.Cut(full, "."); ok {
		ids.qualified[short] = true
		ids.names.add(short, d)
	}
}

func (ids neighborIdentities) named(name string) claim {
	full := swtele.HostnameKey(name)
	if c, ok := ids.names[full]; ok {
		return c
	}
	// A full advertisement can identify a short-only inventory name,
	// but cannot substitute one known DNS domain for another.
	if short, _, ok := strings.Cut(full, "."); ok && !ids.qualified[short] {
		return ids.names[short]
	}
	return claim{}
}

func (ids neighborIdentities) remote(n swtele.Neighbor) *swtele.Device {
	name := ids.named(n.System)
	a := n.MgmtAddr.Unmap()
	if n.ChassisMAC.IsZero() && !a.IsGlobalUnicast() {
		return name.unique()
	}
	var addr claim
	if a.IsGlobalUnicast() {
		addr = ids.addresses[a]
		if managed := addr.managedAt(a); managed != nil {
			addr = claim{first: managed}
		}
	}
	evidence := [...]claim{ids.macs[n.ChassisMAC], name, addr}
	var resolved *swtele.Device
	for _, c := range evidence {
		if d := c.unique(); d != nil {
			resolved = d
			break
		}
	}
	if resolved == nil {
		return nil
	}
	for _, c := range evidence {
		if c.first != nil && !c.contains(resolved) {
			return nil
		}
	}
	return resolved
}

// Scope indexes only the selected observations while retaining fleet-wide
// identities. Its predicate recognizes managed neighbors outside the view.
func (l *Ledger) Scope(devices []*swtele.Device, inventory []device.Device) (*Ledger, func(swtele.Neighbor) bool) {
	ids := l.identities
	if l.scope != nil {
		ids = *l.scope
	}
	ids = ids.withInventory(inventory)
	sub := newLedger(l.Batch, l.At, devices, &ids, nil)
	for source, parent := range l.views {
		if scoped := sub.byMgmt[parent.Identity.Mgmt.Unmap()]; scoped != nil && scoped != source && scoped.SameInventoryDevice(source.Identity) {
			if sub.views == nil {
				sub.views = make(map[*swtele.Device]*swtele.Device)
			}
			sub.views[source] = scoped
		}
	}
	if l.addressView {
		sub.addressView = true
		for key := range sub.ports {
			if d := l.ByMgmt(key.dev.Identity.Mgmt); d != nil {
				sub.ports[key] = l.ports[portKey{d, key.port}]
			}
		}
	}
	return sub, sub.KnownNeighbor
}

func (ids neighborIdentities) withInventory(inventory []device.Device) neighborIdentities {
	if len(inventory) == 0 {
		return ids
	}
	ids.names = maps.Clone(ids.names)
	ids.qualified = maps.Clone(ids.qualified)
	ids.addresses = maps.Clone(ids.addresses)
	for _, id := range inventory {
		addr := id.Mgmt.Unmap()
		if !addr.IsValid() {
			continue
		}
		d := ids.addresses[addr].managedAt(addr)
		if d == nil {
			d = &swtele.Device{Identity: id}
		}
		ids.addName(id.Name, d)
		ids.addresses.add(addr, d)
	}
	return ids
}

func (c claim) managedAt(addr netip.Addr) *swtele.Device {
	if c.first != nil && c.first.Identity.Mgmt.Unmap() == addr {
		return c.first
	}
	for _, d := range c.other {
		if d.Identity.Mgmt.Unmap() == addr {
			return d
		}
	}
	return nil
}

// SameMember reports whether two observations refer to the same managed identity and view.
func SameMember(a, b device.Device) bool {
	return a.Mgmt.Unmap() == b.Mgmt.Unmap() && a.ID == b.ID && a.Platform == b.Platform && a.Labels["view"] == b.Labels["view"]
}
