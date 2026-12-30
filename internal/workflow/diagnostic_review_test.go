package workflow

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/path"
)

func TestDiagnosticReviewComparesForwardingChoices(t *testing.T) {
	t.Parallel()
	makeObservation := func(at time.Time) DiagnosticObservation {
		via := swtele.NextHop{Action: "via", Address: netip.MustParseAddr("203.0.113.1"), Interface: "GE1/0/1"}
		step := path.RouteStep{
			Mgmt: netip.MustParseAddr("192.0.2.1"), VRF: "tenant", Lookup: netip.MustParseAddr("198.51.100.1"), ObservedAt: at,
			NextHop: via,
		}
		return DiagnosticObservation{Path: &DiagnosticPath{Routes: []path.RouteBranch{{Steps: []path.RouteStep{step}}}}}
	}
	a, b := makeObservation(time.Unix(1, 0)), makeObservation(time.Unix(2, 0))
	if a.TargetChanged(b) {
		t.Fatal("new timestamp changed the diagnostic target")
	}
	b.Path.Routes[0].Steps[0].Address = netip.MustParseAddr("203.0.113.2")
	if !a.TargetChanged(b) || CompareDiagnostics(a, b, true).Status != "target_changed" {
		t.Fatal("next-hop change on the same interface was overlooked")
	}
}
