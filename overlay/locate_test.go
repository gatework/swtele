package overlay_test

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele/overlay"
)

func fabricPair(at time.Time) overlay.Snapshot {
	ev := func(host string) overlay.Evidence {
		return overlay.Evidence{Device: netip.MustParseAddr(host), Dimension: "l2routes", Status: evidence.StatusComplete, At: at}
	}
	ingress := ev("192.0.2.1")
	dest := netip.MustParseAddr("198.51.100.10")
	anycast := netip.MustParseAddr("203.0.113.11")
	sc := overlay.Scope{Origin: "tenant", VRF: "blue", VLAN: 10, VNI: 10010}
	remote := overlay.Binding{Evidence: ingress, Scope: sc, VNIAt: at, VRFAt: at, MAC: "02:00:00:00:00:01", IP: dest, Remote: anycast}
	s := overlay.Snapshot{Origin: "tenant", Kind: overlay.Fabric, Bindings: []overlay.Binding{remote}, Peers: []overlay.Peer{{Evidence: ingress, Address: anycast, State: "Up"}}}
	for _, h := range []string{"192.0.2.10", "192.0.2.11"} {
		e := ev(h)
		s.VTEPs = append(s.VTEPs, overlay.VTEP{Evidence: e, Address: anycast, Primary: e.Device, VPCAt: at, Domain: 7, PeerOK: true})
		s.Bindings = append(s.Bindings, overlay.Binding{Evidence: e, Scope: sc, VNIAt: at, VRFAt: at, MAC: remote.MAC, Local: true, Port: "Po20"})
	}
	return s
}

func TestAnycastOwnersNeedMemberProof(t *testing.T) {
	t.Parallel()
	at := time.Now().UTC()
	s := fabricPair(at)
	query := func() overlay.Match {
		r := s.Lookup(s.Bindings[0].IP, s.Bindings[0].Scope, 30*time.Minute)
		if len(r.Matches) != 1 {
			t.Fatalf("got %d matches", len(r.Matches))
		}
		return r.Matches[0]
	}
	m := query()
	if m.DualHomed || len(m.Owners) != 2 || !slices.Contains(m.Gaps, "dual_homing_unconfirmed") {
		t.Fatalf("unproven vPC %+v", m)
	}
	for i := range s.VTEPs {
		s.VTEPs[i].Members = []overlay.VPCMember{{ID: 7, Port: "Po20"}}
	}
	if m = query(); !m.DualHomed {
		t.Fatalf("verified pair %+v", m)
	}
	s.Bindings[1].At = at.Add(-time.Hour)
	if m = query(); m.DualHomed || len(m.Ports) != 1 {
		t.Fatalf("stale second attachment %+v", m)
	}
	s.Bindings[1].At = at
	s.VTEPs[1].VPCAt = time.Time{}
	if m = query(); m.DualHomed {
		t.Fatalf("missing vPC time %+v", m)
	}
}
