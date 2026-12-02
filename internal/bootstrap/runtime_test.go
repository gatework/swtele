package bootstrap

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	nboot "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	nsnap "github.com/gatework/netops/store/snapshot"

	"github.com/gatework/swtele"
)

func TestRuntimeReadAcquiresOnlyStaleDimensions(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	inv := f.c.inv.Inventory
	fleet := nsnap.NewFleet(t.TempDir(), inv)
	f.c.snapshots = fleet
	r := Resources{App: f.app, Environment: &nboot.Environment{RuntimeTTL: time.Hour}, runtime: f.c}
	targets := f.c.inv.supported[:2]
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
		return r.ReadRuntime(t.Context(), devs, dims, mode, time.Now)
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
	f.dial.own = map[string]string{"display cpu-usage": "unparsed", "display memory": "Mem: 1000 200 800 0 0 0 80%\n"}
	devs, fs, err = read(targets[1:], dims[:1], cache.ModeLive)
	if err == nil || len(devs) != 0 || len(fs) != 1 || fs[0].Failure == "" || fs[0].Receipt.Dimensions[0].Status.Complete() {
		t.Fatal("transport success concealed a failed decode")
	}
	// The same switch has a bad CPU response and a usable current memory
	// response. The live query returns the latter and still fails overall.
	devs, fs, err = read(targets[1:], dims, cache.ModeLive)
	if err == nil || len(devs) != 1 || len(devs[0].System.Memory) == 0 || len(fs) != 1 || fs[0].Failure == "" ||
		!fs[0].Receipt.Dimensions[1].Status.Complete() || fs[0].Receipt.Dimensions[1].Source != cache.SourceCollected {
		t.Fatalf("lost current dimension on partial device: %d devices, %v, %v", len(devs), fs, err)
	}
}

func TestRuntimeCacheOnlyOptional(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	inv := f.c.inv.Inventory
	shared := nsnap.NewFleet(t.TempDir(), inv)
	f.c.snapshots = shared
	r := Resources{App: f.app, Environment: &nboot.Environment{RuntimeTTL: time.Hour}, runtime: f.c}
	member, cold := f.c.inv.supported[0], f.c.inv.supported[1]
	const version = "display version"
	at := time.Now().UTC().Add(-time.Minute)
	o := capture.Output{Command: version, Raw: "H3C Comware Software, Version 7.1.070, Release 1234\nH3C S5130 uptime is 5 days", RecordedAt: at}
	if err := shared.MergeCommands(t.Context(), capture.Capture{Host: member.Mgmt, Outputs: []capture.Output{o}}); err != nil {
		t.Fatal(err)
	}
	system := []evidence.Dimension{swtele.DimSystem}
	mixed := []evidence.Dimension{swtele.DimCPU, swtele.DimSystem}
	read := func(d device.Device, dims []evidence.Dimension) ([]*swtele.Device, cache.Freshness, error) {
		t.Helper()
		devs, fs, err := r.ReadRuntime(t.Context(), []device.Device{d}, dims, cache.ModeAuto, time.Now)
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
		devs, fr, err := read(member, system)
		if err != nil || len(devs) != 1 || devs[0].System.Version != "7.1.070 1234" || fr.Attempt != nil || fr.Skipped == cache.SkipNoCredentials || fr.Failure != "" ||
			fr.Receipt.Source != tc.source || fr.Receipt.Dimensions[0].Commands[0].Source != tc.source || !fr.Oldest.Equal(at) ||
			slices.Contains(fr.Stale, swtele.DimSystem) != (tc.source == cache.SourceFallback) {
			t.Fatalf("%s: freshness %+v, err %v", tc.source, fr, err)
		}
	}
	if devs, fr, err := read(cold, system); err == nil || len(devs) != 0 || fr.Failure != failure.CodeUnsupported ||
		fr.Receipt.Source != cache.SourceUnavailable || fr.Attempt != nil || fr.Skipped == cache.SkipNoCredentials || len(f.dial.opened) != 0 {
		t.Fatalf("cold disabled command: %+v, opens %v, err %v", fr, f.dial.opened, err)
	}
	f.c.creds = creds
	r.Environment.RuntimeTTL = time.Hour
	devs, fr, err := read(member, mixed)
	if err != nil || len(devs) != 1 || devs[0].System.Version != "7.1.070 1234" || len(devs[0].System.CPU) == 0 ||
		fr.Receipt.Source != cache.SourceCollected || len(fr.Receipt.Dimensions) != 2 || fr.Receipt.Dimensions[1].Source != cache.SourceReused ||
		fr.Attempt == nil || len(fr.Attempt.Dimensions) != 1 || fr.Attempt.Dimensions[0].Dimension != swtele.DimCPU ||
		!slices.Equal(f.dial.asked, []string{"display cpu-usage"}) || !slices.Equal(f.dial.opened, []netip.Addr{member.Mgmt}) {
		t.Fatalf("mixed refresh: %+v, asked %v, err %v", fr, f.dial.asked, err)
	}
	if _, _, err := read(cold, mixed[:1]); err != nil {
		t.Fatal(err)
	}
	before := len(f.dial.opened)
	devs, fr, err = read(cold, mixed)
	if err != nil || len(devs) != 1 || devs[0].System.Version != "" || len(devs[0].System.CPU) == 0 ||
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
	if _, fr, err := read(cold, system); err == nil || fr.Failure != failure.CodeTimeout || fr.Receipt.Dimensions[0].Commands[0].Failure != failure.CodeTimeout ||
		fr.Attempt != nil || len(f.dial.opened) != before+1 {
		t.Fatalf("stored command failure: %+v, err %v", fr, err)
	}
}
