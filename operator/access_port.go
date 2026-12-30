package operator

import (
	"slices"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/catalog"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/path"
	"github.com/gatework/swtele/topology"
	"github.com/gatework/swtele/vendors"
)

// PortObservation is a private view of the local interface. A topological
// path to a gateway does not demonstrate traffic passing through that path.
type PortObservation struct {
	DeviceKey, Interface, ObservationID, State string
	ObservedAt                                 time.Time
	Evidence                                   []string
}

const accessWindow = 5 * time.Minute

// Require the selected command receipts as well as the decoder's coverage.
// No fallback, inherited sample or duplicate management address may identify
// the device responsible for the port.
func accessWitnesses(id string, members []environment.Member) map[string]map[evidence.Dimension]PathMember {
	out := map[string]map[evidence.Dimension]PathMember{}
	for i := range members {
		m := &members[i]
		address := m.Device.Mgmt.String()
		_, duplicate := out[address]
		out[address] = nil
		if duplicate || m.Receipt.IdentityConflict() || m.Receipt.Source != cache.SourceCollected || m.Capture.Host.Unmap() != m.Device.Mgmt.Unmap() || m.Receipt.DeviceKey() != swtele.ObservationKey(m.Device) {
			continue
		}
		dims := map[evidence.Dimension]PathMember{}
		for _, d := range m.Receipt.Dimensions {
			switch d.Dimension {
			case swtele.DimAddresses, swtele.DimInterfaces, swtele.DimNeighbors, swtele.DimARP, swtele.DimMAC:
			default:
				continue
			}
			if _, ok := dims[d.Dimension]; ok {
				dims[d.Dimension] = PathMember{}
				continue
			}
			dims[d.Dimension] = accessWitness(m, id, d)
		}
		out[address] = dims
	}
	return out
}

func accessWitness(m *environment.Member, id string, d cache.DimensionReceipt) PathMember {
	if !d.Status.Complete() || d.Source != cache.SourceCollected || len(d.Commands) == 0 {
		return PathMember{}
	}
	commands := make([]string, 0, len(d.Commands))
	for _, cmd := range d.Commands {
		if cmd.Source != cache.SourceCollected || cmd.Failure != "" || !vendors.ReplayCommand(m.Device.Platform, cmd.Command, d.Dimension) {
			return PathMember{}
		}
		commands = append(commands, cmd.Command)
	}
	w := m.Observations(id, commands)
	if len(w.Evidence) != len(commands) || w.FirstObservedAt.IsZero() || w.ObservedAt.After(time.Now()) {
		return PathMember{}
	}
	return w
}

func (r collectionReplay) proof(address string, dim evidence.Dimension, w *topology.Window) (PathMember, bool) {
	p := r.witnesses[address][dim]
	d := r.ledger.Device(address)
	if d == nil || d.Identity.Mgmt.String() != address || p.DeviceKey == "" || len(p.Evidence) == 0 || p.DeviceKey != swtele.ObservationKey(d.Identity) || !d.Coverage.Complete(dim) || !p.FirstObservedAt.Equal(d.CollectedAt(dim)) {
		return PathMember{}, false
	}
	*w = w.With(p.FirstObservedAt).With(p.ObservedAt)
	return p, w.Within(accessWindow)
}

func (r collectionReplay) port(address, name string, w *topology.Window) PortObservation {
	p, ok := r.proof(address, swtele.DimInterfaces, w)
	if !ok {
		return PortObservation{}
	}
	port := r.ledger.Device(address).Interfaces.Get(name)
	if port == nil || (port.Kind != swtele.KindPhysical && port.Kind != swtele.KindAggregate) {
		return PortObservation{}
	}
	result := PortObservation{DeviceKey: p.DeviceKey, Interface: port.Name, ObservedAt: p.FirstObservedAt, Evidence: p.Evidence, State: "unknown"}
	if len(p.Evidence) == 1 {
		result.ObservationID = p.Evidence[0]
	}
	switch {
	case port.Oper == swtele.StateUp && port.Admin != swtele.StateDown:
		result.State = "up"
	case port.Oper == swtele.StateDown:
		result.State = "down"
	}
	return result
}

func (o *CollectionLocation) inspectAccess(r collectionReplay, graph *topology.Graph) {
	o.GatewayAddresses = map[string][]string{}
	o.GatewayVirtual = map[string]map[string]string{}
	for _, gw := range o.Location.Gateways {
		o.gatewayAddresses(r, gw)
	}
	p, ok := o.Location.Attachment()
	if !ok || p.VLAN <= 0 || o.Location.Confidence == locate.Device {
		return
	}
	w := topology.Window{}.With(p.ObservedAt).With(p.RoleObservedAt)
	for _, b := range o.Location.Bindings {
		if _, ok := r.proof(b.Mgmt, swtele.DimARP, &w); !ok || b.ObservedAt.IsZero() || b.MAC != o.Location.MAC || b.VLAN != 0 && b.VLAN != p.VLAN {
			o.AccessGaps = append(o.AccessGaps, "binding_unverified")
			return
		}
	}
	if fdb, ok := r.proof(p.Mgmt, swtele.DimMAC, &w); !ok {
		o.AccessGaps = append(o.AccessGaps, "fdb_unverified")
		return
	} else if len(fdb.Evidence) == 1 {
		o.AccessFDB = fdb.Evidence[0]
	}
	if len(p.Peers) > 0 {
		if neighbors, ok := r.proof(p.Mgmt, swtele.DimNeighbors, &w); !ok {
			o.AccessGaps = append(o.AccessGaps, "neighbor_unverified")
			return
		} else if len(neighbors.Evidence) == 1 {
			o.AccessNeighbor = neighbors.Evidence[0]
		}
	}
	o.AccessPort = r.port(p.Mgmt, p.Interface, &w)
	if o.AccessPort.State == "" || o.AccessPort.State == "unknown" {
		o.AccessGaps = append(o.AccessGaps, "port_state_unverified")
		return
	}
	o.AccessDeviceID = r.ledger.Device(p.Mgmt).Identity.ID
	if len(o.Location.Gateways) == 0 {
		o.AccessGaps = append(o.AccessGaps, "uplink_unverified")
		return
	}
	var routes *path.AccessMap
	seen := map[string]bool{}
	for _, gw := range o.Location.Gateways {
		if gw.Mgmt == p.Mgmt || seen[gw.Mgmt] {
			continue
		}
		seen[gw.Mgmt] = true
		if routes == nil {
			routes = path.BuildAccessMap(r.ledger, graph, catalog.Snapshot{}, "", "", p.VLAN)
		}
		tree := routes.Trace(p.Mgmt, gw.Mgmt)
		if len(tree.Branches) == 0 || tree.Truncated {
			o.AccessGaps = append(o.AccessGaps, "uplink_unverified")
		}
		for _, branch := range tree.Branches {
			o.uplink(r, branch, w)
		}
	}
}

func (o *CollectionLocation) gatewayAddresses(r collectionReplay, gw locate.Gateway) {
	var w topology.Window
	if _, ok := r.proof(gw.Mgmt, swtele.DimARP, &w); !ok {
		return
	}
	k := gw.Mgmt + "/" + gw.Interface
	if virtual := gw.VirtualAddresses(r.ledger.Device(gw.Mgmt).L3.ARP); len(virtual) > 0 {
		o.GatewayVirtual[k] = virtual
	}
	if _, ok := r.proof(gw.Mgmt, swtele.DimAddresses, &w); !ok {
		return
	}
	i := r.ledger.Device(gw.Mgmt).Interfaces.Get(gw.Interface)
	if i == nil || i.VRF != gw.VRF || i.VLANID.OK && gw.VLAN != 0 && i.VLANID.V != gw.VLAN {
		return
	}
	for _, a := range i.Addresses {
		ip := a.Prefix.Addr().Unmap()
		if a.Prefix.IsValid() && !ip.IsUnspecified() && !ip.IsMulticast() && ip.Zone() == "" && !slices.Contains(o.GatewayAddresses[k], ip.String()) {
			o.GatewayAddresses[k] = append(o.GatewayAddresses[k], ip.String())
		}
	}
}

func (o *CollectionLocation) uplink(r collectionReplay, branch []path.Segment, w topology.Window) {
	if len(branch) == 0 {
		return
	}
	var refs []string
	for _, s := range branch {
		for _, end := range []path.Terminal{s.From, s.To} {
			p, ok := r.proof(end.Node, swtele.DimNeighbors, &w)
			if !ok {
				o.AccessGaps = append(o.AccessGaps, "uplink_unverified")
				return
			}
			refs = append(refs, p.Evidence...)
		}
		if s.Carriage != "allowed" {
			o.AccessGaps = append(o.AccessGaps, "uplink_vlan_unverified")
		}
	}
	first := branch[0].From
	p := r.port(first.Node, first.Port, &w)
	if p.State == "" || p.State == "unknown" {
		o.AccessGaps = append(o.AccessGaps, "uplink_unverified")
		return
	}
	if !slices.ContainsFunc(o.Uplinks, func(old PortObservation) bool { return old.Interface == p.Interface }) {
		p.Evidence = slices.Concat(p.Evidence, refs)
		o.Uplinks = append(o.Uplinks, p)
	}
}
