package overlay_test

import (
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/overlay"
)

func TestDualHomingExplainsAllEvidence(t *testing.T) {
	t.Parallel()
	at := time.Now().UTC()
	skew := 30 * time.Minute
	for _, tc := range []struct {
		name string
		edit func(*overlay.Snapshot, *locate.Location)
		want bool
	}{
		{name: "matching pair", want: true},
		{name: "fabric alone", edit: func(_ *overlay.Snapshot, l *locate.Location) {
			*l = locate.Location{IP: l.IP, Confidence: locate.Unknown}
		}, want: true},
		{name: "different local VLAN mapped to the same VNI", edit: func(s *overlay.Snapshot, l *locate.Location) {
			l.Access[1].VLAN, s.Bindings[2].VLAN = 20, 20
		}, want: true},
		{name: "local VLAN mismatch", edit: func(_ *overlay.Snapshot, l *locate.Location) { l.Access[1].VLAN++ }},
		{name: "ARP from different VLAN", edit: func(_ *overlay.Snapshot, l *locate.Location) { l.Bindings[0].VLAN++ }},
		{name: "ARP from different VRF", edit: func(_ *overlay.Snapshot, l *locate.Location) { l.Bindings[0].VRF = "other" }},
		{name: "another possible port", edit: func(_ *overlay.Snapshot, l *locate.Location) { l.Candidates = l.Access[:1] }},
		{name: "unrelated access port", edit: func(_ *overlay.Snapshot, l *locate.Location) { l.Access[0].Interface = "Po30" }},
		{name: "configured domain disagreement", edit: func(_ *overlay.Snapshot, l *locate.Location) {
			l.VPC = &locate.VPCCandidate{Domain: "99", ID: "7"}
		}},
		{name: "shared stale peer sample", edit: func(s *overlay.Snapshot, l *locate.Location) {
			s.VTEPs[1].VPCAt = at.Add(-20 * time.Minute)
			l.Bindings[0].ObservedAt = at.Add(20 * time.Minute)
		}},
		{name: "forwarding role outside joint window", edit: func(s *overlay.Snapshot, l *locate.Location) {
			s.Bindings[1].At = at.Add(-20 * time.Minute)
			l.Access[0].RoleObservedAt = at.Add(20 * time.Minute)
		}},
		{name: "stale tenant mapping", edit: func(s *overlay.Snapshot, l *locate.Location) {
			s.Bindings[2].VNIAt = at.Add(-20 * time.Minute)
			l.Access[1].ObservedAt = at.Add(20 * time.Minute)
		}},
		{name: "fabric dimensions span two windows", edit: func(s *overlay.Snapshot, _ *locate.Location) {
			s.VTEPs[0].VPCAt, s.VTEPs[1].VPCAt = at.Add(-20*time.Minute), at.Add(20*time.Minute)
		}},
		{name: "remote observation competes", edit: func(s *overlay.Snapshot, _ *locate.Location) {
			b := s.Bindings[0]
			b.Remote = b.Device
			s.Bindings = append(s.Bindings, b)
		}},
		{name: "partial local observation", edit: func(s *overlay.Snapshot, _ *locate.Location) {
			s.Bindings[1].Status = evidence.StatusPartial
		}},
		{name: "frozen forwarding row", edit: func(s *overlay.Snapshot, _ *locate.Location) { s.Bindings[2].Flags = "PF" }},
		{name: "vPC member lists disagree", edit: func(s *overlay.Snapshot, _ *locate.Location) {
			s.VTEPs[0].Members = append(s.VTEPs[0].Members, overlay.VPCMember{ID: 11, Port: "Po20"})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := fabricPair(at)
			for i := range s.VTEPs {
				s.VTEPs[i].Members = []overlay.VPCMember{{ID: 7, Port: "Po20"}}
			}
			b := s.Bindings[0]
			mac, err := swtele.ParseMAC(b.MAC)
			if err != nil {
				t.Fatal(err)
			}
			l := locate.Location{Query: b.IP.String(), IP: b.IP, MAC: mac, Confidence: locate.Ambiguous,
				Bindings: []locate.Binding{{Mgmt: b.Device.String(), IP: b.IP, MAC: mac, VRF: b.VRF, VLAN: b.VLAN, ObservedAt: at}}}
			for _, p := range s.Bindings[1:] {
				l.Access = append(l.Access, locate.Port{Mgmt: p.Device.String(), Interface: "port-channel20", VLAN: p.VLAN, ObservedAt: at, RoleObservedAt: at})
			}
			if tc.edit != nil {
				tc.edit(&s, &l)
			}
			r := s.Lookup(b.IP, overlay.Scope{}, skew)
			if got := r.ConfirmsDualHoming(l, skew); got != tc.want {
				t.Errorf("confirmed = %t, want %t; matches %+v", got, tc.want, r.Matches)
			}
		})
	}
}
