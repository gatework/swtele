package observations

import (
	"context"

	"github.com/gatework/fabric/observation"
	"github.com/gatework/netops/capture"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/overlay"
)

func fabricEvidence(e observation.Evidence) overlay.Evidence {
	return overlay.Evidence{Device: e.Device, Dimension: e.Dimension, Status: e.Status, At: e.At}
}

func addFabric(ctx context.Context, s *overlay.Snapshot, c capture.Capture) (usable, complete bool) {
	facts, err := observation.ProjectOverlay(ctx, c)
	if err != nil {
		return false, false
	}
	complete = true
	for _, e := range facts.Evidence {
		s.Evidence = append(s.Evidence, fabricEvidence(e))
		if e.Absent {
			continue
		}
		usable = usable || e.Status.Usable()
		complete = complete && e.Status.Complete() && !e.At.IsZero()
		if e.At.After(s.At) {
			s.At = e.At
		}
	}
	if v := facts.VTEP; v != nil {
		out := overlay.VTEP{Evidence: fabricEvidence(v.Evidence), Primary: v.Primary, Address: v.Address, Domain: v.Domain, PeerOK: v.PeerOK, VPCAt: v.VPCAt}
		for _, m := range v.Members {
			out.Members = append(out.Members, overlay.VPCMember{ID: m.ID, Port: m.Port})
		}
		s.VTEPs = append(s.VTEPs, out)
	}
	for _, p := range facts.Peers {
		s.Peers = append(s.Peers, overlay.Peer{Evidence: fabricEvidence(p.Evidence), Address: p.Address, State: p.State})
	}
	scope := func(sc observation.Scope) overlay.Scope {
		return overlay.Scope{Origin: s.Origin, VLAN: sc.VLAN, VNI: sc.VNI, VRF: sc.VRF}
	}
	for _, v := range facts.Segments {
		s.Segments = append(s.Segments, overlay.Segment{Evidence: fabricEvidence(v.Evidence), Scope: scope(v.Scope), Layer: v.Layer, State: v.State})
	}
	for _, b := range facts.Bindings {
		m, err := swtele.ParseMAC(b.MAC)
		if err != nil || m.IsZero() || m[0]&1 != 0 {
			continue
		}
		s.Bindings = append(s.Bindings, overlay.Binding{
			Evidence: fabricEvidence(b.Evidence), Scope: scope(b.Scope), VNIAt: b.VNIAt, VRFAt: b.VRFAt,
			MAC: m.String(), IP: b.IP, Port: b.Port, Remote: b.Remote, Local: b.Local,
			Producer: b.Producer, Flags: b.Flags, Sequence: b.Sequence,
		})
	}
	return usable, usable && complete
}
