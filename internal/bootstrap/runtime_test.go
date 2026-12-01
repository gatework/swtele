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
	nsnap "github.com/gatework/netops/store/snapshot"

	"github.com/gatework/swtele"
)

func TestRuntimeReadAcquiresOnlyStaleDimensions(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	inv, _ := device.New(f.c.inv)
	fleet := nsnap.NewFleet(t.TempDir(), inv)
	f.c.snapshots = fleet
	r := Resources{App: f.app, Environment: &nboot.Environment{RuntimeTTL: time.Hour}, runtime: f.c}
	targets := f.c.inv[:2]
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
