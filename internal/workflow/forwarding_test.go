package workflow

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
)

func TestRetainForwardingUsesThisRound(t *testing.T) {
	t.Parallel()
	id := device.Device{ID: "a", Mgmt: netip.MustParseAddr("192.0.2.1")}
	at := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	table := func(vrf string) []swtele.ForwardingTable {
		return []swtele.ForwardingTable{{VRF: vrf, Family: "ipv4", ObservedAt: at, Coverage: evidence.StatusComplete}}
	}
	parent := swtele.New(id, at)
	replaceForwarding(parent, table("frozen"))
	for _, tc := range []struct {
		name      string
		received  evidence.Status
		requested bool
		want      string
	}{
		{"unrelated refresh preserves overlay", evidence.StatusNotRequested, false, "frozen"},
		{"new native route supersedes overlay", evidence.StatusComplete, true, "current"},
		{"device rejected route command", evidence.StatusFailed, true, ""},
		{"planned route command never returned", evidence.StatusNotRequested, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			full := swtele.New(id, at)
			replaceForwarding(full, table("from_parent_raw"))
			current := swtele.New(id, at.Add(time.Minute))
			if tc.received == evidence.StatusComplete {
				replaceForwarding(current, table("current"))
			}
			current.Observe(swtele.DimForwarding, tc.received)
			var rc cache.Receipt
			if tc.requested {
				rc.Dimensions = []cache.DimensionReceipt{{Dimension: swtele.DimForwarding, Status: tc.received}}
			}
			retainForwarding(full, parent, current, &rc)
			if tc.want == "" {
				if len(full.L3.Forwarding) > 0 || full.Coverage.Complete(swtele.DimForwarding) {
					t.Fatal("stale parent routes survived a failed attempt")
				}
				return
			}
			if len(full.L3.Forwarding) != 1 || full.L3.Forwarding[0].VRF != tc.want || !full.CollectedAt(swtele.DimForwarding).Equal(at) {
				t.Fatalf("wrong route source or timestamp: %+v", full.L3.Forwarding)
			}
		})
	}
}

func TestRetainPointLookupResultsPerAddressVRFAndSource(t *testing.T) {
	t.Parallel()
	id := device.Device{ID: "a", Mgmt: netip.MustParseAddr("198.51.100.1")}
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	older := swtele.RouteObservation{Destination: netip.MustParseAddr("192.0.2.101"), Source: "rib", VRF: "blue", ObservedAt: at, Coverage: evidence.StatusComplete}
	cef := older
	cef.Source = "cef"
	other := older
	other.VRF = "red"
	parent := swtele.New(id, at)
	parent.L3.Lookups = []swtele.RouteObservation{older, cef, other}
	parent.Observe(swtele.DimRouteLookups, evidence.StatusComplete)
	fresh := swtele.New(id, at.Add(time.Minute))
	failed := older
	failed.ObservedAt = fresh.Observed
	failed.Coverage = evidence.StatusFailed
	fresh.L3.Lookups = []swtele.RouteObservation{failed}
	fresh.Observe(swtele.DimRouteLookups, evidence.StatusFailed)
	if !observed(fresh, []evidence.Dimension{swtele.DimRouteLookups}) || observed(fresh, []evidence.Dimension{swtele.DimForwarding}) {
		t.Fatal("point-only refusal must supersede its previous answer")
	}
	retainForwarding(fresh, parent, fresh, nil)
	if o := fresh.L3.LookupObservations(older.Destination, "blue"); len(o) != 2 || o[0].Coverage != evidence.StatusFailed || o[1].Source != "cef" || fresh.CollectedAt(swtele.DimRouteLookups) != at {
		t.Fatalf("point evidence leaked, disappeared or received a new time: %+v", fresh.L3.Lookups)
	}
	follow := swtele.New(id, fresh.Observed)
	otherRound := swtele.New(id, at)
	follow.L3.Lookups = []swtele.RouteObservation{older}
	retainForwarding(follow, fresh, otherRound, nil)
	if len(follow.L3.Lookups) != 3 || follow.L3.Lookups[0].Coverage != evidence.StatusFailed || parent.L3.Lookups[0].Coverage != evidence.StatusComplete {
		t.Fatal("unrelated re-decode resurrected a superseded answer or mutated a published batch")
	}
	rc := cache.Receipt{Dimensions: []cache.DimensionReceipt{{Dimension: swtele.DimRouteLookups, Status: evidence.StatusFailed}}}
	retainForwarding(follow, fresh, otherRound, &rc)
	if len(follow.L3.Lookups) != 0 || follow.Coverage.Status(swtele.DimRouteLookups) != evidence.StatusFailed {
		t.Fatal("unscoped failed lookup reused a previous answer")
	}
	archived := swtele.New(id, at)
	archived.L3.Lookups = []swtele.RouteObservation{older}
	retainForwarding(archived, follow, otherRound, nil)
	if len(archived.L3.Lookups) != 0 || archived.Coverage.Status(swtele.DimRouteLookups) != evidence.StatusFailed {
		t.Fatal("merged raw input bypassed the failed parent observation")
	}
}

func TestRefreshNeverCarriesRoutesBetweenViews(t *testing.T) {
	t.Parallel()
	at := time.Unix(100, 0)
	id := device.Device{ID: "edge", Mgmt: netip.MustParseAddr("192.0.2.1"), Labels: map[string]string{"view": "one"}}
	parent := swtele.New(id, at)
	replaceForwarding(parent, []swtele.ForwardingTable{{Family: "ipv4", ObservedAt: at, Coverage: evidence.StatusComplete}})
	parent.L3.RecordLookup(swtele.RouteObservation{Destination: netip.MustParseAddr("198.51.100.1"), Source: "rib", Coverage: evidence.StatusComplete, ObservedAt: at})
	id.Labels = map[string]string{"view": "two"}
	full := swtele.New(id, at)
	replaceForwarding(full, parent.L3.Forwarding)
	full.L3.Lookups = parent.L3.Lookups
	retainForwarding(full, parent, swtele.New(id, at), nil)
	if len(full.L3.Forwarding)+len(full.L3.Lookups) != 0 || full.Coverage.Complete(swtele.DimForwarding) || !full.CollectedAt(swtele.DimForwarding).IsZero() {
		t.Fatal(full.L3)
	}
}
