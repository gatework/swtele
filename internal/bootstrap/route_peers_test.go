package bootstrap

import (
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	nsnap "github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
)

const (
	testRouteCommand = "display ip routing-table"
	testPeerCommand  = "display bgp peer ipv4 unicast"
	testRouteBody    = "Destinations : 1 Routes : 1\nDestination/Mask Proto Pre Cost NextHop Interface\n" +
		"203.0.113.0/24 Static 60 0 192.0.2.254 Vlan2\n"
	testPeerBody = "Total number of peers: 1   Peers in established state: 1\n" +
		"192.0.2.254 64512 0 0 0 0 0001h00m Established\n"
)

func TestRuntimeRoutePeerCacheDoesNotTriggerRefresh(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	fleet := nsnap.NewFleet(t.TempDir(), f.c.inv.Inventory)
	f.c.snapshots = fleet
	r := Resources{App: f.app, runtime: f.c}
	id := f.c.inv.all[0]
	at := time.Now().UTC().Truncate(time.Second)
	old := at.Add(-72 * time.Hour)
	save := func(cmd, text string, stamp time.Time) {
		t.Helper()
		c := capture.Capture{Host: id.Mgmt, Outputs: []capture.Output{{Command: cmd, Raw: text, RecordedAt: stamp}}}
		if err := fleet.MergeCommands(t.Context(), c); err != nil {
			t.Fatal(err)
		}
	}
	read := func(mode cache.Mode) (*swtele.Device, cache.Freshness) {
		t.Helper()
		ds, fs, err := r.ReadRuntime(t.Context(), []device.Device{id}, []evidence.Dimension{swtele.DimForwarding}, mode, time.Now, "ipv4")
		if err != nil || len(ds) != 1 || len(fs) != 1 || fs[0].Failure != "" || len(fs[0].Stale) != 0 ||
			len(fs[0].Receipt.Dimensions) != 1 || !fs[0].Receipt.Dimensions[0].Status.Complete() {
			t.Fatalf("required route evidence: %+v, %v", fs, err)
		}
		return ds[0], fs[0]
	}
	save(testRouteCommand, testRouteBody, at)
	for _, havePeer := range []bool{false, true} {
		if havePeer {
			// Previously collected spelling, decoded but absent from the live profile.
			save("display bgp peer ipv4", testPeerBody, old)
		}
		for _, mode := range []cache.Mode{cache.ModeAuto, cache.ModeOffline} {
			d, fsh := read(mode)
			if (len(d.L3.Peers) == 1) != havePeer || havePeer && !d.CollectedAt(swtele.DimBGP).Equal(old) ||
				!fsh.Oldest.Equal(at) || len(f.dial.opened) != 0 {
				t.Fatalf("optional historical peer changed route freshness: %+v, peers %+v", fsh, d.L3.Peers)
			}
		}
	}
	f.dial.own = map[string]string{testRouteCommand: testRouteBody}
	d, live := read(cache.ModeLive)
	if len(d.L3.Peers) != 0 || len(f.dial.opened) != 1 || live.Receipt.Source != cache.SourceCollected ||
		!slices.Equal(f.dial.asked, []string{testRouteCommand, "display ospf peer"}) {
		t.Fatalf("live read used an old or disabled protocol probe: %+v, %v", d.L3.Peers, f.dial.asked)
	}
}

func TestRouteCollectionStoresOnlyCurrentPeerEvidence(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	r := Resources{App: f.app, runtime: f.c}
	id := f.c.inv.all[0]
	dims := []evidence.Dimension{swtele.DimForwarding}
	f.c.extra = true
	f.dial.own = map[string]string{
		testRouteCommand: testRouteBody, testRouteCommand + " all-routes": "VPN instance: public instance\n" + testRouteBody,
		"display ipv6 routing-table": "Destinations : 0 Routes : 0\n", testPeerCommand: testPeerBody,
	}
	app := r.RouteCollectionApp()
	refresh := func(v *workflow.View) (workflow.RefreshResult, *workflow.View) {
		t.Helper()
		res, next, err := app.Refresh(t.Context(), v, workflow.RefreshRequest{
			Devices: []*swtele.Device{v.Ledger.ByMgmt(id.Mgmt)}, Dims: dims, Inventory: true,
		})
		if err != nil || len(res.Current) != 1 || len(res.Partial) != 0 || len(res.Failed) != 0 || res.Batch == "" {
			t.Fatalf("route collection incomplete: %+v, %v", res, err)
		}
		return res, next
	}
	res, next := refresh(f.parent)
	if len(res.Current[0].L3.Peers) != 1 || len(next.Ledger.ByMgmt(id.Mgmt).L3.Peers) != 1 || len(f.dial.opened) != 1 {
		t.Fatalf("explicit collection lost the peer or opened extra sessions: %v", f.dial.asked)
	}
	f.dial.stopAt = testPeerCommand
	res, _ = refresh(next)
	if len(res.Current[0].L3.Peers) != 0 || res.Current[0].Coverage.Status(swtele.DimBGP) != evidence.StatusFailed ||
		res.Receipts[0].Failure != failure.CodeUnset || len(f.dial.opened) != 2 {
		t.Fatalf("failed optional probe changed core collection: %+v", res.Receipts)
	}
}

func TestRoutePeerSupplementKeepsForwardingPlanSeparate(t *testing.T) {
	t.Parallel()
	d := device.Device{Platform: "h3c"}
	for _, enabled := range []bool{false, true} {
		c := &collector{extra: enabled}
		probes := routePeerProbes{Probes: c, extra: enabled}
		required := probes.ProbeCommands(d, []evidence.Dimension{swtele.DimForwarding})
		optional := probes.OptionalCommands(d)
		if !slices.Contains(required, testRouteCommand) || slices.Contains(required, testPeerCommand) || slices.Contains(optional, testRouteCommand) || slices.Contains(optional, testPeerCommand) != enabled {
			t.Fatalf("required %v optional %v", required, optional)
		}
	}
}
