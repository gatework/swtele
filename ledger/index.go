package ledger

import (
	"bytes"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/netops/device"

	"github.com/gatework/swtele"
)

// DeviceIndex stores selector fields, listing counts and the evidence needed to
// resolve direct peers without opening another device's forwarding tables.
type DeviceIndex struct {
	Identity       device.Device   `json:"identity"`
	Hostname       string          `json:"hostname,omitempty"`
	ConfiguredName string          `json:"configured_name,omitempty"`
	Model          string          `json:"model,omitempty"`
	LearnedModel   string          `json:"learned_model,omitempty"`
	Observed       time.Time       `json:"observed"`
	Ports          int             `json:"ports"`
	PortsUp        int             `json:"ports_up"`
	Addresses      []netip.Addr    `json:"addresses,omitempty"`
	MACs           []swtele.MAC    `json:"macs,omitempty"`
	Advertisements []Advertisement `json:"advertisements,omitempty"`
	Peers          []string        `json:"peers,omitempty"`
}

// Advertisement is the identity and model evidence in a neighbor report.
type Advertisement struct {
	Name    string     `json:"name,omitempty"`
	Address netip.Addr `json:"address,omitzero"`
	MAC     swtele.MAC `json:"mac,omitzero"`
	Model   string     `json:"model,omitempty"`
}

// IndexDevice describes one newly decoded device before fleet enrichment.
func IndexDevice(d *swtele.Device) DeviceIndex {
	e := DeviceIndex{Identity: d.Identity, Hostname: d.System.Hostname, Observed: d.Observed}
	if d.System.ModelFrom != "neighbor" {
		e.Model = d.System.Model
	}
	if d.Config != nil {
		e.ConfiguredName = d.Config.Hostname
	}
	macs := map[swtele.MAC]bool{}
	if d.Stack != nil && !d.Stack.MAC.IsZero() {
		macs[d.Stack.MAC] = true
	}
	ips := map[netip.Addr]bool{}
	for _, p := range d.Interfaces.All() {
		if p.Kind == swtele.KindPhysical {
			e.Ports++
			if p.Up() {
				e.PortsUp++
			}
		}
		if !p.MAC.IsZero() {
			macs[p.MAC] = true
		}
		for _, a := range p.Addresses {
			if ip := a.Prefix.Addr().Unmap(); ip.IsValid() {
				ips[ip] = true
			}
		}
	}
	e.Addresses = slices.SortedFunc(maps.Keys(ips), netip.Addr.Compare)
	e.MACs = slices.SortedFunc(maps.Keys(macs), func(a, b swtele.MAC) int { return bytes.Compare(a[:], b[:]) })
	seen := map[Advertisement]bool{}
	for _, n := range d.Neighbors {
		a := Advertisement{n.System, n.MgmtAddr, n.ChassisMAC, modelOf(n)}
		if !seen[a] {
			e.Advertisements = append(e.Advertisements, a)
			seen[a] = true
		}
	}
	return e
}

func (e DeviceIndex) selectionDevice() *swtele.Device {
	d := &swtele.Device{Identity: e.Identity}
	d.System.Hostname, d.System.Model = e.Hostname, e.Model
	if e.LearnedModel != "" {
		d.System.Model = e.LearnedModel
	}
	if e.ConfiguredName != "" {
		d.Config = &swtele.DeviceConfig{Hostname: e.ConfiguredName}
	}
	return d
}

func (m Manifest) identities() neighborIdentities {
	ids := newNeighborIdentities()
	for _, e := range m.Index {
		d := &swtele.Device{Identity: e.Identity}
		ids.addName(e.Identity.Name, d)
		ids.addName(e.Hostname, d)
		ids.addresses.add(e.Identity.Mgmt.Unmap(), d)
		for _, ip := range e.Addresses {
			ids.addresses.add(ip, d)
		}
		for _, mac := range e.MACs {
			ids.macs.add(mac, d)
		}
	}
	return ids
}

// ResolvePeers recomputes relationships across the published fleet, including
// inherited observations whose neighbor identity may now resolve differently.
func (m Manifest) ResolvePeers() {
	ids := m.identities()
	peers := map[string][]string{}
	models := map[string]string{}
	hosts := slices.Clone(m.Devices)
	slices.SortFunc(hosts, func(a, b string) int { return m.Index[a].Identity.Mgmt.Compare(m.Index[b].Identity.Mgmt) })
	for _, h := range hosts {
		for _, n := range m.Index[h].Advertisements {
			d := ids.remote(swtele.Neighbor{System: n.Name, MgmtAddr: n.Address, ChassisMAC: n.MAC})
			if d == nil {
				continue
			}
			p := d.Identity.Mgmt.String()
			if p == h {
				continue
			}
			peers[h] = append(peers[h], p)
			peers[p] = append(peers[p], h)
			if models[p] == "" && m.Index[p].Model == "" {
				models[p] = n.Model
			}
		}
	}
	for h, e := range m.Index {
		slices.Sort(peers[h])
		e.Peers, e.LearnedModel = slices.Compact(peers[h]), models[h]
		m.Index[h] = e
	}
}

// Selection limits device file reads. PeerHops expands incoming and outgoing links.
// Hosts, when supplied, pins previously selected identities.
type Selection struct {
	Selectors []device.Selector
	Hosts     map[string]bool
	PeerHops  int
}

// SelectedHosts matches the same names and inventory fields as Ledger.Select.
func (m Manifest) SelectedHosts(s Selection) map[string]bool {
	selected := map[string]bool{}
	for h, e := range m.Index {
		if s.Hosts != nil && !s.Hosts[h] {
			continue
		}
		d := e.selectionDevice()
		if !slices.ContainsFunc(s.Selectors, func(sel device.Selector) bool { return !d.Matches(sel, e.Identity) }) {
			selected[h] = true
		}
	}
	for h, id := range m.Unavailable {
		if s.Hosts != nil && !s.Hosts[h] {
			continue
		}
		if !slices.ContainsFunc(s.Selectors, func(sel device.Selector) bool { return !sel.Match(id) }) {
			selected[h] = true
		}
	}
	return selected
}

// ReadHosts lists the observation files needed for this selection and peer radius.
func (m Manifest) ReadHosts(s Selection) []string {
	keep := m.SelectedHosts(s)
	frontier := slices.Collect(maps.Keys(keep))
	for depth := 0; depth < s.PeerHops && len(frontier) > 0; depth++ {
		var next []string
		for _, h := range frontier {
			for _, peer := range m.Index[h].Peers {
				if !keep[peer] {
					keep[peer] = true
					next = append(next, peer)
				}
			}
		}
		frontier = next
	}
	hosts := make([]string, 0, len(keep))
	for _, h := range m.Devices {
		if keep[h] {
			hosts = append(hosts, h)
		}
	}
	return hosts
}

// IndexedLedger uses full-fleet identity evidence even when the observation
// files were selected. Ambiguous chassis and interface aliases stay ambiguous.
func (m Manifest) IndexedLedger(devs []*swtele.Device) *Ledger {
	ids := m.identities()
	for _, d := range devs {
		if e := m.Index[d.Identity.Mgmt.String()]; d.System.Model == "" && e.LearnedModel != "" {
			d.System.Model, d.System.ModelFrom = e.LearnedModel, "neighbor"
		}
	}
	return newLedger(m.Batch, m.At, devs, &ids)
}

// Summary is the operator-facing description of a batch; device files are not needed.
type Summary struct {
	Totals

	Batch            string    `json:"batch"`
	At               time.Time `json:"at"`
	SnapshotID       string    `json:"snapshot_id,omitempty"`
	ConfigSnapshotID string    `json:"config_snapshot_id,omitempty"`
	Parent           string    `json:"parent,omitempty"`
	Latest           bool      `json:"latest"`
	Error            string    `json:"error,omitempty"`
}

// Totals are the counts shown by ledger list.
type Totals struct {
	Devices     int `json:"devices"`
	Ports       int `json:"ports"`
	PortsUp     int `json:"ports_up"`
	Failed      int `json:"failed"`
	Partial     int `json:"partial"`
	Unsupported int `json:"unsupported"`
}

// Count totals the observations represented by this manifest.
func (m Manifest) Count() Totals {
	t := Totals{Devices: len(m.Devices), Failed: len(m.Failed), Partial: len(m.Partial), Unsupported: len(m.Unsupported)}
	for _, e := range m.Index {
		t.Ports += e.Ports
		t.PortsUp += e.PortsUp
	}
	return t
}

// Summary returns fleet counts without loading observation files.
func (m Manifest) Summary(latest string) Summary {
	return Summary{Batch: m.Batch, At: m.At, SnapshotID: m.SnapshotID, ConfigSnapshotID: m.ConfigSnapshotID, Parent: m.Parent, Totals: m.Totals, Latest: m.Batch == latest}
}
