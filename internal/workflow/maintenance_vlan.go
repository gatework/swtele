package workflow

import (
	"slices"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/topology"
)

// Keep the existing local port and evidence scope. A physical member does
// not inherit MAC entries learned on the whole group.
func (w *withdrawal) scopeMACs(r *ExposureReport) {
	if w.opts.VLAN == 0 || r.PotentialMACs == nil {
		return
	}
	ports := map[string]bool{w.port: true}
	if a := w.root.Aggregate(r.Port); a != nil {
		for _, m := range a.Members {
			ports[swtele.InterfaceKey(m.Port)] = true
		}
	}
	macs := map[swtele.MAC]bool{}
	for _, e := range w.root.L2.MACs {
		if e.VLAN == w.opts.VLAN && e.OnPort() && (w.port == "" || ports[swtele.InterfaceKey(e.Port)]) {
			macs[e.MAC] = true
		}
	}
	n := len(macs)
	r.PotentialMACs = &n
}

// The network-level exposure count is physical by default. For an
// explicit VLAN report only the confirmed downstream legs carrying it.
func (w *withdrawal) restrictExposure(r *ExposureReport, scoped map[[2]string]bool) {
	if w.opts.VLAN == 0 {
		return
	}
	devices := map[string]bool{}
	r.Items = slices.DeleteFunc(r.Items, func(e Exposure) bool {
		if !scoped[[2]string{e.DeviceKey, swtele.InterfaceKey(e.Port)}] {
			return true
		}
		devices[e.DeviceKey] = true
		return false
	})
	r.Devices, r.Ports = len(devices), len(r.Items)
}

// Only an unambiguous unmanaged AP may supply tagged attachment evidence.
// A managed neighboring switch is transit even if its name resembles an AP.
func (w *withdrawal) apUplink(d *swtele.Device, port string) bool {
	found := false
	for l := range w.v.Graph.LinksOn(d, port) {
		if l.State != topology.Unmanaged || l.B.Device != nil || !locate.AdvertisesAP(l.Neighbor) {
			return false
		}
		found = true
	}
	return found
}

// Access PVIDs and observed VLANs behind an AP can coexist. Transit
// learning and the list of permitted tags alone are not attachments.
func (w *withdrawal) vlans(d *swtele.Device) map[int]int {
	out := map[int]int{}
	ports := map[string]*swtele.Interface{}
	for _, i := range d.Interfaces.All() {
		if w.localEdge && (d != w.root || i.Key() != w.port) {
			continue
		}
		if !i.Up() || i.ForwardingDown() || i.Aggregate != "" || i.Switching == nil || i.Switching.Mode == swtele.ModeRouted {
			continue
		}
		if i.Switching.Mode != swtele.ModeAccess {
			if w.apUplink(d, i.Name) {
				ports[i.Key()] = i
			}
			continue
		}
		if w.v.Graph.Role(d, i.Name) != topology.RoleEdge && !w.apUplink(d, i.Name) {
			continue
		}
		vlan, ok := i.Switching.PVID.Get()
		if !ok || vlan < 1 || vlan > 4094 {
			w.gap("vlan_unknown")
			continue
		}
		if w.opts.VLAN == 0 || vlan == w.opts.VLAN {
			out[vlan]++
		}
	}
	if len(ports) > 0 {
		w.learnedVLANs(d, ports, out)
	}
	if len(out) != 0 || w.localEdge {
		return out
	}
	return w.fallbackVLANs(d)
}

func (w *withdrawal) fallbackVLANs(d *swtele.Device) map[int]int {
	out := map[int]int{}
	if w.opts.VLAN != 0 {
		if d == w.root {
			out[w.opts.VLAN] = 0
		}
		return out
	}
	for _, sub := range w.opts.Network.Subnets {
		if sub.VLAN > 0 && sub.VLAN <= 4094 && w.scopeMatch(sub, d) {
			out[sub.VLAN] = 0
		}
	}
	if len(out) == 0 {
		out[0] = 0
		w.gap("vlan_unknown")
	}
	return out
}

func (w *withdrawal) learnedVLANs(d *swtele.Device, ports map[string]*swtele.Interface, out map[int]int) {
	var window topology.Window
	for _, dim := range []evidence.Dimension{swtele.DimMAC, swtele.DimInterfaces, swtele.DimNeighbors} {
		ref := w.ref(d, dim)
		if ref.Gap != "" {
			w.gap(ref.Gap)
			return
		}
		next, ok := window.Add(ref.ObservedAt, w.v.Manifest.ObservationSkew)
		if !ok {
			w.gap("observation_skew")
			return
		}
		window = next
	}
	type attachment struct {
		port string
		vlan int
	}
	seen := map[attachment]bool{}
	for _, e := range d.L2.MACs {
		if !e.OnPort() || e.VLAN < 1 || e.VLAN > 4094 || w.opts.VLAN != 0 && w.opts.VLAN != e.VLAN {
			continue
		}
		key := attachment{swtele.InterfaceKey(e.Port), e.VLAN}
		i := ports[key.port]
		if i == nil || seen[key] {
			continue
		}
		sw := i.Switching
		if sw.Allowed != nil && !sw.Allowed.Contains(e.VLAN) || sw.Passing != nil && !sw.Passing.Contains(e.VLAN) {
			w.gap("vlan_mismatch")
			continue
		}
		seen[key] = true
		out[e.VLAN]++
	}
	if w.localEdge && len(seen) > 0 {
		w.risk("local_attachment_removed")
	}
}
