package bootstrap

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"
	nsnap "github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/swtele"
)

func TestRuntimeReadAcquiresOnlyStaleDimensions(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	inv := f.c.inv.Inventory
	fleet := nsnap.NewFleet(t.TempDir(), inv)
	f.c.snapshots = fleet
	r := Resources{App: f.app, Environment: &nboot.Environment{RuntimeTTL: time.Hour}, runtime: f.c}
	targets := f.c.inv.all[:2]
	at := time.Now().UTC().Add(-time.Minute)
	c := capture.Capture{Host: targets[0].Mgmt, Outputs: []capture.Output{
		{Command: "display cpu-usage", Raw: "unparsed", RecordedAt: at},
		{Command: "display memory", Raw: "Mem: 1000 200 800 0 0 0 80%", RecordedAt: at},
	}}
	if _, err := fleet.Merge(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	dims := []evidence.Dimension{swtele.DimCPU, swtele.DimMemory}
	read := func(devs []device.Device, dims []evidence.Dimension, mode cache.Mode) ([]*swtele.Device, []cache.Freshness, error) {
		return r.ReadRuntime(t.Context(), devs, dims, mode, time.Now, "")
	}
	devs, fs, err := read(targets[:1], dims, cache.ModeAuto)
	if err != nil || len(devs) != 1 || !slices.Equal(f.dial.asked, []string{"display cpu-usage"}) ||
		!slices.Equal(f.dial.opened, []netip.Addr{targets[0].Mgmt}) {
		t.Fatalf("auto: %d devices, %d probes, %d sessions, err %v", len(devs), len(f.dial.asked), len(f.dial.opened), err)
	}
	receipt := fs[0].Receipt
	if len(receipt.Dimensions) != 2 || receipt.Dimensions[0].Source != cache.SourceCollected ||
		receipt.Dimensions[1].Source != cache.SourceReused || !receipt.Dimensions[1].ObservedAt.Equal(at) ||
		devs[0].System.CPU[0].Min5.V != 3 || devs[0].System.Memory[0].Used.V != 200*1024 {
		t.Fatal("mixed-dimension query lost values, sources or sample times")
	}
	creds := f.c.creds
	f.c.creds = credentialSource(func() (map[string]string, error) {
		t.Fatal("cache-only read opened credentials")
		return nil, nil
	})
	if _, fs, err = read(targets[:1], dims, cache.ModeAuto); err != nil || fs[0].Receipt.Source != cache.SourceReused {
		t.Fatalf("fresh cache: %v", err)
	}
	r.Environment.RuntimeTTL = time.Nanosecond
	devs, fs, err = read(targets, dims, cache.ModeOffline)
	if err == nil || len(devs) != 1 || len(fs) != 2 || len(fs[0].Stale) != 2 || fs[0].Receipt.Source != cache.SourceStored || fs[1].Failure == "" {
		t.Fatal("offline did not distinguish stored stale evidence from a missing device")
	}
	if gaps, ok := errors.AsType[*RuntimeCoverageError](err); !ok || gaps.Unwrap() != nil || gaps.Incomplete != 1 || gaps.Total != 2 {
		t.Fatalf("expected a standalone coverage error for the missing target: %v", err)
	}

	// Fail the first device despite its cached CPU. The next ops.Read group
	// must still deliver the other device, solely from its current session.
	f.c.creds, f.dial.opened, f.dial.asked = creds, nil, nil
	f.dial.offline[targets[0].Mgmt] = true
	devs, fs, err = read(targets, dims[:1], cache.ModeLive)
	if err == nil || len(devs) != 1 || devs[0].Identity.ID != targets[1].ID || len(devs[0].System.Memory) != 0 ||
		len(fs) != 2 || fs[0].Failure == "" || fs[0].Receipt.Source != cache.SourceUnavailable ||
		fs[1].Failure != "" || !fs[1].Refreshed || fs[1].Receipt.Source != cache.SourceCollected ||
		!slices.Equal(f.dial.opened, []netip.Addr{targets[0].Mgmt, targets[1].Mgmt}) {
		t.Fatal("mixed live read lost a success, dialed outside its selection, or supplied historical data")
	}
	if gaps, ok := errors.AsType[*RuntimeCoverageError](err); !ok || gaps.Unwrap() == nil {
		t.Fatalf("live transport failure was reduced to coverage: %v", err)
	}
	f.dial.own = map[string]string{"display cpu-usage": "unparsed", "display memory": "Mem: 1000 200 800 0 0 0 80%\n"}
	devs, fs, err = read(targets[1:], dims[:1], cache.ModeLive)
	if err == nil || len(devs) != 0 || len(fs) != 1 || fs[0].Failure == "" || fs[0].Receipt.Dimensions[0].Status.Complete() {
		t.Fatal("transport success concealed a failed decode")
	}
	// The same switch has a bad CPU response and a usable current memory
	// response. The live query returns the latter and still fails overall.
	devs, fs, err = read(targets[1:], dims, cache.ModeLive)
	if err == nil || len(devs) != 1 || len(devs[0].System.Memory) == 0 || len(fs) != 1 || fs[0].Failure == "" ||
		!fs[0].Receipt.Dimensions[1].Status.Complete() || fs[0].Receipt.Dimensions[1].Source != cache.SourceCollected ||
		fs[0].Attempt == nil || !fs[0].Attempt.Dimensions[0].Status.Complete() || fs[0].Receipt.Dimensions[0].Status.Complete() {
		t.Fatalf("lost current dimension on partial device: %d devices, %v, %v", len(devs), fs, err)
	}
	live, err := f.app.Live(t.Context(), []*swtele.Device{f.parent.Ledger.ByMgmt(targets[1].Mgmt)}, dims)
	if err == nil || live == nil || live.Ledger.ByMgmt(targets[1].Mgmt) == nil || len(live.Ledger.ByMgmt(targets[1].Mgmt).System.Memory) == 0 || live.Ledger.ByMgmt(targets[1].Mgmt).Coverage.Complete(swtele.DimCPU) {
		t.Fatalf("standalone live lost current memory or accepted failed CPU: %v", err)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	_, _, err = r.ReadRuntime(cancelled, targets, dims, cache.ModeAuto, time.Now, "")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("lost cancellation: %v", err)
	}
}

func TestRuntimeCacheOnlyOptional(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	inv := f.c.inv.Inventory
	shared := nsnap.NewFleet(t.TempDir(), inv)
	f.c.snapshots = shared
	r := Resources{App: f.app, Environment: &nboot.Environment{RuntimeTTL: time.Hour}, runtime: f.c}
	member, cold := f.c.inv.all[0], f.c.inv.all[1]
	const command = "display bgp peer ipv4 unicast"
	at := time.Now().UTC().Add(-time.Minute)
	o := capture.Output{Command: command, Raw: testPeerBody, RecordedAt: at}
	if err := shared.MergeCommands(t.Context(), capture.Capture{Host: member.Mgmt, Outputs: []capture.Output{o}}); err != nil {
		t.Fatal(err)
	}
	bgp := []evidence.Dimension{swtele.DimBGP}
	mixed := []evidence.Dimension{swtele.DimCPU, swtele.DimBGP}
	read := func(d device.Device, dims []evidence.Dimension) ([]*swtele.Device, cache.Freshness, error) {
		t.Helper()
		devs, fs, err := r.ReadRuntime(t.Context(), []device.Device{d}, dims, cache.ModeAuto, time.Now, "")
		if len(fs) != 1 || fs[0].Receipt == nil {
			t.Fatalf("receipts = %v, err = %v", fs, err)
		}
		return devs, fs[0], err
	}
	creds := f.c.creds
	f.c.creds = credentialSource(func() (map[string]string, error) {
		t.Fatal("cache-only dimension opened credentials")
		return nil, nil
	})
	for _, tc := range []struct {
		ttl    time.Duration
		source cache.Source
	}{{time.Hour, cache.SourceReused}, {time.Second, cache.SourceFallback}} {
		r.Environment.RuntimeTTL = tc.ttl
		devs, fr, err := read(member, bgp)
		if err != nil || len(devs) != 1 || len(devs[0].L3.Peers) != 1 || fr.Attempt != nil || fr.Skipped == cache.SkipNoCredentials || fr.Failure != "" ||
			fr.Receipt.Source != tc.source || fr.Receipt.Dimensions[0].Commands[0].Source != tc.source || !fr.Oldest.Equal(at) ||
			slices.Contains(fr.Stale, swtele.DimBGP) != (tc.source == cache.SourceFallback) {
			t.Fatalf("%s: freshness %+v, err %v", tc.source, fr, err)
		}
	}
	if devs, fr, err := read(cold, bgp); err == nil || len(devs) != 0 || fr.Failure != failure.CodeUnsupported ||
		fr.Receipt.Source != cache.SourceUnavailable || fr.Attempt != nil || fr.Skipped == cache.SkipNoCredentials || len(f.dial.opened) != 0 {
		t.Fatalf("cold disabled command: %+v, opens %v, err %v", fr, f.dial.opened, err)
	}
	f.c.creds = creds
	r.Environment.RuntimeTTL = time.Hour
	devs, fr, err := read(member, mixed)
	if err != nil || len(devs) != 1 || len(devs[0].L3.Peers) != 1 || len(devs[0].System.CPU) == 0 ||
		fr.Receipt.Source != cache.SourceCollected || len(fr.Receipt.Dimensions) != 2 || fr.Receipt.Dimensions[0].Dimension != swtele.DimBGP || fr.Receipt.Dimensions[0].Source != cache.SourceReused ||
		fr.Attempt == nil || len(fr.Attempt.Dimensions) != 1 || fr.Attempt.Dimensions[0].Dimension != swtele.DimCPU ||
		!slices.Equal(f.dial.asked, []string{"display cpu-usage"}) || !slices.Equal(f.dial.opened, []netip.Addr{member.Mgmt}) {
		t.Fatalf("mixed refresh: %+v, asked %v, err %v", fr, f.dial.asked, err)
	}
	if _, _, err := read(cold, mixed[:1]); err != nil {
		t.Fatal(err)
	}
	before := len(f.dial.opened)
	devs, fr, err = read(cold, mixed)
	if err != nil || len(devs) != 1 || len(devs[0].L3.Peers) != 0 || len(devs[0].System.CPU) == 0 ||
		fr.Receipt.Source != cache.SourceReused || fr.Failure != "" || fr.Attempt != nil || len(f.dial.opened) != before {
		t.Fatalf("missing optional forced a refresh or hid regular evidence: %+v, err %v", fr, err)
	}
	f.dial.offline[member.Mgmt] = true
	r.Environment.RuntimeTTL = time.Nanosecond
	devs, fr, err = read(member, mixed)
	if err != nil || len(devs) != 1 || fr.Attempt == nil || fr.Failure == "" || fr.Failure != fr.Attempt.Failure ||
		fr.Receipt.Source != cache.SourceFallback || len(fr.Attempt.Dimensions) != 1 || len(f.dial.opened) != before+1 {
		t.Fatalf("actual refresh failure and stored fallback: %+v, err %v", fr, err)
	}
	o.Failure = failure.CodeTimeout
	if err := shared.MergeCommands(t.Context(), capture.Capture{Host: cold.Mgmt, Outputs: []capture.Output{o}}); err != nil {
		t.Fatal(err)
	}
	if _, fr, err := read(cold, bgp); err == nil || fr.Failure != failure.CodeTimeout || fr.Receipt.Dimensions[0].Commands[0].Failure != failure.CodeTimeout ||
		fr.Attempt != nil || len(f.dial.opened) != before+1 {
		t.Fatalf("stored command failure: %+v, err %v", fr, err)
	}
}

func TestRuntimeRouteFamilyControlsReceiptAndProbePlan(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	fleet := nsnap.NewFleet(t.TempDir(), f.c.inv.Inventory)
	f.c.snapshots = fleet
	member := f.c.inv.all[0]
	const (
		v4       = "display ip routing-table"
		v6       = "display ipv6 routing-table"
		all      = v4 + " all-routes"
		ipv4Body = "Destinations : 1 Routes : 1\nDestination/Mask Proto Pre Cost NextHop Interface\n0.0.0.0/0 Static 60 0 192.0.2.1 Vlan2\n"
		ipv6Body = "Destinations : 1 Routes : 1\nDestination: 2001:db8:1::/64  Protocol  : Static\nNextHop    : fe80::1           Preference: 60\nInterface  : XGE1/0/1          Cost      : 0\n"
	)
	f.dial.own = map[string]string{v4: ipv4Body, v6: ipv6Body, all: "VPN instance: public instance\n" + ipv4Body}
	r := Resources{App: f.app, Environment: &nboot.Environment{RuntimeTTL: time.Hour}, runtime: f.c}
	dims := []evidence.Dimension{swtele.DimForwarding}
	read := func(family string, mode cache.Mode) ([]*swtele.Device, cache.Freshness, error) {
		t.Helper()
		devs, fs, err := r.ReadRuntime(t.Context(), []device.Device{member}, dims, mode, time.Now, family)
		if len(fs) != 1 {
			t.Fatalf("receipts=%d err=%v", len(fs), err)
		}
		return devs, fs[0], err
	}
	devs, fr, err := read("ipv4", cache.ModeAuto)
	if err != nil || len(devs) != 1 || len(devs[0].L3.Forwarding) != 1 || !slices.Equal(f.dial.asked, []string{v4}) || !fr.Receipt.Dimensions[0].Status.Complete() {
		t.Fatalf("default IPv4 probes %v, err %v", f.dial.asked, err)
	}
	for _, mode := range []cache.Mode{cache.ModeAuto, cache.ModeOffline} {
		if devs, fr, err = read("ipv4", mode); err != nil || len(devs) != 1 || len(fr.Receipt.Dimensions[0].Commands) != 1 || len(f.dial.opened) != 1 {
			t.Fatalf("cache mode %s planned extra probes: %+v %v", mode, fr, err)
		}
	}
	devs, fr, err = read("ipv6", cache.ModeAuto)
	if err == nil || len(devs) != 0 || fr.Failure != failure.CodeUnsupported || len(f.dial.opened) != 1 {
		t.Fatalf("disabled IPv6 probe attempted collection: %+v, %v", fr, err)
	}
	cached := capture.Capture{Host: member.Mgmt, Outputs: []capture.Output{{Command: v6, Raw: ipv6Body, RecordedAt: time.Now().Add(-time.Minute)}}}
	if err = fleet.MergeCommands(t.Context(), cached); err != nil {
		t.Fatal(err)
	}
	devs, fr, err = read("ipv6", cache.ModeAuto)
	if err != nil || len(devs) != 1 || len(devs[0].L3.Forwarding) != 1 || devs[0].L3.Forwarding[0].Family != "ipv6" || !slices.Equal(f.dial.asked, []string{v4}) || fr.Receipt.Source != cache.SourceReused {
		t.Fatalf("stored IPv6 request: %v, err %v", f.dial.asked, err)
	}
	dims = []evidence.Dimension{swtele.DimForwarding, swtele.DimARP, swtele.DimMAC, swtele.DimInterfaces}
	if devs, fr, err = read("ipv6", cache.ModeLive); err == nil || len(devs) != 0 || fr.Failure != failure.CodeUnsupported || len(f.dial.opened) != 1 {
		t.Fatalf("live read used disabled probe or cache: %+v %v", fr, err)
	}
	dims = []evidence.Dimension{swtele.DimForwarding}
	f.c.extra = true
	devs, fr, err = read("ipv6", cache.ModeLive)
	peers := []string{"display ospf peer", "display bgp peer ipv4 unicast"}
	if err != nil || len(devs) != 1 || !slices.Equal(f.dial.asked, slices.Concat([]string{v4, v6}, peers)) || fr.Receipt.Source != cache.SourceCollected {
		t.Fatalf("enabled IPv6 probe %v %v", f.dial.asked, err)
	}
	f.dial.offline[member.Mgmt] = true
	if devs, fr, err = read("ipv6", cache.ModeLive); err == nil || len(devs) != 0 || fr.Receipt.Source != cache.SourceUnavailable {
		t.Fatalf("failed live request returned cached IPv6: %+v, %v", fr, err)
	}
	f.dial.offline[member.Mgmt] = false
	f.c.extra = true
	f.dial.asked = nil
	devs, fr, err = read("ipv4", cache.ModeLive)
	if err != nil || len(devs) != 1 || !slices.Equal(f.dial.asked, slices.Concat([]string{v4, all}, peers)) || len(fr.Receipt.Dimensions[0].Commands) != 2 {
		t.Fatalf("opted-in IPv4 probe scope %v, err %v", f.dial.asked, err)
	}
}

func TestLiveVersionQueriesOnlyOneProbe(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	f.c.snapshots = nsnap.NewFleet(t.TempDir(), f.c.inv.Inventory)
	r := Resources{App: f.app, Environment: &nboot.Environment{RuntimeTTL: time.Hour}, runtime: f.c}
	member := f.c.inv.all[0]
	for _, tc := range []struct {
		body   string
		status evidence.Status
	}{
		{"H3C Comware Software, Version 7.1, Release R1\nH3C LAB uptime is 0 seconds\n", evidence.StatusComplete},
		{"H3C Comware Software, Version 7.1, Release R1\n", evidence.StatusPartial},
	} {
		f.dial.asked = nil
		f.dial.own = map[string]string{"display version": tc.body}
		ds, fs, err := r.ReadRuntime(t.Context(), []device.Device{member}, []evidence.Dimension{swtele.DimVersion}, cache.ModeLive, time.Now, "")
		if (err == nil) != tc.status.Complete() || !slices.Equal(f.dial.asked, []string{"display version"}) || len(ds) != 1 || len(fs) != 1 {
			t.Fatalf("live version: devices=%d, commands=%v, err=%v", len(ds), f.dial.asked, err)
		}
		if ds[0].RunningVersion() != "7.1 R1" || ds[0].Coverage.Status(swtele.DimVersion) != tc.status || ds[0].System.Uptime.OK != tc.status.Complete() || fs[0].Receipt.Dimensions[0].Source != cache.SourceCollected {
			t.Fatalf("unexpected %s version evidence", tc.status)
		}
	}
}

type brokenPeerStore struct {
	*nsnap.Fleet
	err error
}

func (s brokenPeerStore) LoadCommands(ctx context.Context, host netip.Addr, commands []string) (capture.Capture, bool, error) {
	if slices.Contains(commands, testPeerCommand) && !slices.Contains(commands, testRouteCommand) {
		return capture.Capture{}, false, s.err
	}
	return s.Fleet.LoadCommands(ctx, host, commands)
}

func TestRuntimeOptionalCacheFailureReportsErrorAndKeepsRoutes(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	cause := errors.New("unreadable peer cache")
	s := brokenPeerStore{Fleet: nsnap.NewFleet(t.TempDir(), f.c.inv.Inventory), err: cause}
	f.c.snapshots = s
	r := Resources{App: f.app, runtime: f.c}
	id := f.c.inv.all[0]
	c := capture.Capture{Host: id.Mgmt, Outputs: []capture.Output{{Command: testRouteCommand, Raw: testRouteBody, RecordedAt: time.Now().UTC().Add(-time.Minute)}}}
	if err := s.MergeCommands(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	ds, fs, err := r.ReadRuntime(t.Context(), []device.Device{id}, []evidence.Dimension{swtele.DimForwarding}, cache.ModeOffline, time.Now, "ipv4")
	if !errors.Is(err, cause) || len(ds) != 1 || !ds[0].Coverage.Complete(swtele.DimForwarding) || len(fs) != 1 || fs[0].Failure != failure.CodeStorage || len(f.dial.opened) != 0 {
		t.Fatalf("route coverage: %d, freshness: %+v, err: %v", len(ds), fs, err)
	}
}

func TestRuntimeRejectsForeignCapture(t *testing.T) {
	t.Parallel()
	fixture := newOnlineFixture(t)
	r := Resources{App: fixture.app}
	id := fixture.c.inv.all[0]
	at := time.Now().UTC()
	commands := []string{"display cpu-usage"}
	c := capture.Capture{Host: id.Mgmt, DeviceKey: cache.DeviceKey(id, "foreign"), Outputs: []capture.Output{{Command: commands[0], Raw: "CPU usage: 25%", RecordedAt: at}}}
	eligible := r.runtimeEligible([]evidence.Dimension{swtele.DimCPU}, commands)
	if _, err := eligible(t.Context(), id, c); failure.Primary(err) != failure.CodeDrifted {
		t.Errorf("foreign capture eligibility: %v", err)
	}
	group := ops.Refreshed{Captures: []capture.Capture{c}, Freshness: []cache.Freshness{{Device: id, Refreshed: true}}}
	devs, fs, gaps, err := r.decodeRuntime(t.Context(), group, commands, nil, cache.ModeOffline, at)
	if err != nil || len(devs) != 0 || gaps != 1 || fs[0].Failure != failure.CodeDrifted || fs[0].Refreshed {
		t.Fatalf("foreign capture: %d devices, %d gaps, %v, %v", len(devs), gaps, fs[0].Failure, err)
	}
}
