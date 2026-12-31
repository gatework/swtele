package workflow

import (
	"slices"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/topology"
)

// A pair requires one reciprocal physical cable for every selected member.
// Identical group numbers or similar interface names are not evidence of a peer.
type bundlePeer struct {
	device *swtele.Device
	group  *swtele.Aggregate
	remove string
	seen   map[string]bool
}

func (w *withdrawal) pairedMember(local swtele.AggMember) (*swtele.Device, *swtele.Aggregate, swtele.AggMember, string) {
	const missing = "peer_bundle_unverified"
	var zero swtele.AggMember
	links := slices.Collect(w.v.Graph.LinksOn(w.root, local.Port))
	if len(links) != 1 || links[0].State != topology.Confirmed {
		return nil, nil, zero, missing
	}
	l := links[0]
	peer := l.B.Device
	if peer == nil || peer == w.root || peer.Identity.Site != w.root.Identity.Site {
		return nil, nil, zero, missing
	}
	window, gap := w.v.checkedLink(w.obs, topology.Window{}, l)
	if gap != "" {
		return nil, nil, zero, missing
	}
	for _, d := range []*swtele.Device{w.root, peer} {
		for _, dim := range []evidence.Dimension{swtele.DimNeighbors, swtele.DimInterfaces, swtele.DimAggregates} {
			ref := w.ref(d, dim)
			next, ok := window.Add(ref.ObservedAt, w.v.Manifest.ObservationSkew)
			if ref.Gap != "" || !ok {
				return nil, nil, zero, missing
			}
			window = next
		}
	}
	i := peer.Interfaces.Get(l.B.Port)
	if i == nil || i.Kind != swtele.KindPhysical || i.Aggregate == "" {
		return nil, nil, zero, missing
	}
	a := peer.Aggregate(i.Aggregate)
	if a == nil {
		return nil, nil, zero, missing
	}
	for _, m := range a.Members {
		if swtele.InterfaceKey(m.Port) == i.Key() {
			return peer, a, m, ""
		}
	}
	return nil, nil, zero, "peer_bundle_conflict"
}

func (w *withdrawal) pairedBundle(a *swtele.Aggregate, remove string) (bundlePeer, string) {
	const conflict = "peer_bundle_conflict"
	p := bundlePeer{seen: map[string]bool{}}
	for _, local := range a.Members {
		removed := swtele.InterfaceKey(local.Port) == swtele.InterfaceKey(remove)
		if !local.Selected && !removed {
			continue
		}
		d, peer, remote, gap := w.pairedMember(local)
		if gap != "" {
			return bundlePeer{}, gap
		}
		key := swtele.InterfaceKey(remote.Port)
		if p.seen[key] || local.Selected != remote.Selected || p.device != nil && (p.device != d || p.group != peer) {
			return bundlePeer{}, conflict
		}
		if a.Mode != "" && peer.Mode != "" && a.Mode != peer.Mode ||
			local.PartnerConflict(remote, peer.SystemID) || remote.PartnerConflict(local, a.SystemID) {
			return bundlePeer{}, conflict
		}
		p.device, p.group, p.seen[key] = d, peer, true
		if removed {
			p.remove = remote.Port
		}
	}
	if p.group == nil {
		return bundlePeer{}, "peer_bundle_unverified"
	}
	if swtele.InterfaceKey(remove) == swtele.InterfaceKey(a.Name) {
		p.remove = p.group.Name
	}
	for _, m := range p.group.Members {
		if m.Selected && !p.seen[swtele.InterfaceKey(m.Port)] {
			return bundlePeer{}, conflict
		}
	}
	return p, ""
}

func (w *withdrawal) bundleEnd(d *swtele.Device, group, remove string) *BundleAssessment {
	v := w.v
	if prev := w.opts.Previous; prev != nil {
		old := prev.Ledger.ByMgmt(d.Identity.Mgmt)
		if old != nil && old.SameObservation(d.Identity) && !w.obs.index.hardwareChanged(d, prev.Measurements(), old) {
			v = v.WithPrevious(prev)
		}
	}
	b := v.MaintenanceBundle(d, group, remove)
	for _, dim := range []evidence.Dimension{swtele.DimInterfaces, swtele.DimAggregates} {
		if reason := w.ref(d, dim).Gap; reason != "" {
			return &BundleAssessment{Gaps: []string{reason, "member_state_unknown"}}
		}
	}
	if b.InBPS != nil || b.OutBPS != nil {
		if gap := w.ref(d, swtele.DimRates).Gap; gap != "" {
			addCode(&b.Gaps, gap)
			b.InBPS, b.OutBPS, b.WindowSeconds = nil, nil, 0
		}
	}
	return &b
}

func (w *withdrawal) bundle(group, port string) {
	m := w.report
	m.Bundle = w.bundleEnd(w.root, group, port)
	b := m.Bundle
	for _, gap := range b.Gaps {
		w.gap(gap)
	}
	for _, risk := range b.Risks {
		w.risk(risk)
	}
	if b.ActiveAfter == nil || b.ActiveBefore == nil {
		return
	}
	w.bindPeer(w.root.Aggregate(group), port)
	if slices.Contains(m.Risks, "peer_already_down") {
		return
	}
	switch {
	case *b.ActiveBefore == 0:
		w.risk("already_down")
	case *b.ActiveAfter == 0:
		w.risk("bundle_lost")
	case *b.ActiveAfter == 1 && *b.ActiveBefore > 1:
		w.risk("last_member")
	case *b.ActiveAfter < *b.ActiveBefore:
		w.risk("capacity_reduced")
	}
	if *b.ActiveAfter == 0 || slices.Contains(m.Risks, "min_links") || slices.Contains(m.Risks, "peer_min_links") {
		m.EffectiveCapacityAfter = new(uint64)
		return
	}
	// A known local ceiling can disprove sufficient capacity even if
	// another leg is unknown. It cannot prove end-to-end headroom.
	w.overload(b, m.EffectiveCapacityAfter, "")
	if m.PeerBundle != nil {
		w.overload(m.PeerBundle, m.EffectiveCapacityAfter, "peer_")
	}
}

func (w *withdrawal) overload(b *BundleAssessment, effective *uint64, prefix string) {
	limit := effective
	if limit == nil {
		limit = b.CapacityAfter
	}
	if limit == nil {
		return
	}
	if b.InBPS != nil && *b.InBPS > float64(*limit) {
		w.risk(prefix + "in_overload")
	}
	if b.OutBPS != nil && *b.OutBPS > float64(*limit) {
		w.risk(prefix + "out_overload")
	}
}

func (w *withdrawal) bindPeer(a *swtele.Aggregate, port string) {
	m := w.report
	peer, gap := w.pairedBundle(a, port)
	if gap != "" {
		w.peerGap = gap
		w.gap(gap)
		return
	}
	b := w.bundleEnd(peer.device, peer.group.Name, peer.remove)
	m.PeerDeviceKey = swtele.ObservationKey(peer.device.Identity)
	m.PeerGroup, m.PeerPort = PublicPort(peer.group.Name), PublicPort(peer.remove)
	m.PeerBundle = b
	for _, code := range b.Gaps {
		w.gap("peer_" + code)
	}
	for _, code := range b.Risks {
		w.risk("peer_" + code)
	}
	if b.ActiveBefore == nil || b.ActiveAfter == nil {
		w.peerGap = "peer_bundle_unverified"
		w.gap(w.peerGap)
		return
	}
	if *b.ActiveBefore != *m.Bundle.ActiveBefore || *b.ActiveAfter != *m.Bundle.ActiveAfter {
		w.peerGap = "peer_bundle_conflict"
		w.gap(w.peerGap)
		return
	}
	if a.Mode != peer.group.Mode && (a.Mode == swtele.AggLACP || peer.group.Mode == swtele.AggLACP) {
		w.peerGap = "peer_lacp_unverified"
		w.gap(w.peerGap)
	}
	if gap := m.lacpGap(); gap != "" {
		w.gap(gap)
		return
	}
	m.EffectiveCapacityBefore = lowerCapacity(m.Bundle.CapacityBefore, b.CapacityBefore)
	if !slices.Contains(m.Gaps, "min_links_unknown") && !slices.Contains(m.Gaps, "peer_min_links_unknown") {
		m.EffectiveCapacityAfter = lowerCapacity(m.Bundle.CapacityAfter, b.CapacityAfter)
	}
}

// Missing synchronization or distribution invalidates an effective
// two-ended rate even when the raw line speeds are known.
func (m *MaintenanceReport) lacpGap() string {
	for _, prefix := range []string{"peer_", ""} {
		code := prefix + "lacp_unverified"
		if slices.Contains(m.Gaps, code) || slices.Contains(m.Risks, prefix+"lacp_unhealthy") {
			return code
		}
	}
	return ""
}

func lowerCapacity(local, remote *uint64) *uint64 {
	if local == nil || remote == nil {
		return nil
	}
	result := min(*local, *remote)
	return &result
}
