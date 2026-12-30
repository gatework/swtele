package workflow

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/locate"
)

func TestFreshAttachmentNeedsBothClocks(t *testing.T) {
	t.Parallel()
	binding := func(at time.Time) locate.Location {
		return locate.Location{
			IP: netip.MustParseAddr("192.0.2.10"), MAC: swtele.MAC{2, 0, 0, 0, 0, 1}, Confidence: locate.Exact,
			Access:   []locate.Port{{Mgmt: "192.0.2.1", Interface: "GE1/0/1", VLAN: 10, ObservedAt: at}},
			Bindings: []locate.Binding{{Site: "west", VLAN: 10, VRF: "red", ObservedAt: at}},
		}
	}
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	before, after := binding(at), binding(at.Add(time.Hour))
	if !freshAttachment(before, after) {
		t.Fatal("ordered observations rejected")
	}
	for _, alter := range []func(*locate.Location){
		func(l *locate.Location) { l.Bindings[0].ObservedAt = at },
		func(l *locate.Location) { l.Access[0].ObservedAt = at },
		func(l *locate.Location) { l.Bindings[0].VRF = "green" },
		func(l *locate.Location) { l.Confidence = locate.Ambiguous },
		func(l *locate.Location) { l.MAC[5] = 99 },
	} {
		next := binding(at.Add(time.Hour))
		alter(&next)
		if freshAttachment(before, next) {
			t.Fatalf("unverified endpoint continuity: %+v", next)
		}
	}
}
