package bootstrap

import (
	"context"
	"encoding/json"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netparse/observation"
	"github.com/gatework/swtele/overlay"
)

func sourceResources(t *testing.T) *Resources {
	t.Helper()
	root := t.TempDir()
	return &Resources{Data: filepath.Join(root, "data"), Config: Config{ObservationSources: []ObservationSource{{Kind: overlay.Fabric, Name: "dc"}}}, boot: nboot.Env{Home: root}, Environment: &nboot.Environment{Name: "default"}}
}

func sourceEvidence(t *testing.T, d device.Device, at time.Time) environment.Member {
	t.Helper()
	kind := observation.Fabric
	outputs := []capture.Output{
		{Command: "show mac address-table", Raw: "MAC Address: 0200.0000.0001", RecordedAt: at},
		{Command: "show unrelated", Raw: "ignored", RecordedAt: at},
		{Command: "show running-config", Raw: "hostname leaf\n", RecordedAt: at},
	}
	e := observation.Evidence{Device: d.Mgmt, At: at, Status: evidence.StatusComplete, Dimension: "macs"}
	b := observation.Binding{Evidence: e, MAC: "02:00:00:00:00:01", Port: "Eth1/4", Local: true}
	if d.Platform == "h3c_wireless" {
		kind = observation.Wireless
		e.Dimension = "clients"
		b = observation.Binding{Evidence: e, MAC: "02:00:00:00:00:10", IP: netip.MustParseAddr("192.0.2.10"), AP: "AP-1", Local: true}
		outputs = []capture.Output{{Command: "display wlan client verbose", Raw: "client", RecordedAt: at}}
	}
	snap := observation.Snapshot{Kind: kind, At: at, Evidence: []observation.Evidence{e}, Bindings: []observation.Binding{b}}
	steps := map[evidence.Dimension]int{e.Dimension: 1}
	var absent []evidence.Dimension
	extra := e
	if kind == observation.Fabric {
		extra.Dimension = "configuration"
		steps[extra.Dimension] = 3
		absent = []evidence.Dimension{"vpc", "nve_peers", "nve_vnis", "l2routes", "mac_ips"}
	} else {
		extra.Dimension = "access_points"
		steps[extra.Dimension] = 2
		outputs = append(outputs, capture.Output{Command: "display wlan ap all verbose", Raw: "AP-1", RecordedAt: at})
	}
	snap.Evidence = append(snap.Evidence, extra)
	for _, dim := range absent {
		snap.Evidence = append(snap.Evidence, observation.Evidence{Dimension: dim, Device: d.Mgmt, Status: evidence.StatusNotRequested})
	}
	body, err := json.Marshal(observation.NewProjection(snap, steps, absent))
	if err != nil {
		t.Fatal(err)
	}
	// The pinned member remains replayable even if a newer snapshot won.
	r := cache.Receipt{Device: d, Source: cache.SourceCollected, Stored: false}
	for i, o := range outputs {
		dim := evidence.Dimension("other")
		if i == 0 {
			dim = e.Dimension
		} else if i+1 == steps[extra.Dimension] {
			dim = extra.Dimension
		}
		r.Dimensions = append(r.Dimensions, cache.DimensionReceipt{Dimension: dim, Status: evidence.StatusComplete, ObservedAt: at, Source: cache.SourceCollected, Commands: []cache.CommandReceipt{{Command: o.Command, Source: cache.SourceCollected, Digest: o.Digest(), ObservedAt: at}}})
	}
	return environment.Member{Device: d, Receipt: r, Projection: body, Capture: capture.Capture{Host: d.Mgmt, DeviceKey: r.DeviceKey(), Outputs: outputs}}
}

func publishSource(ctx context.Context, t *testing.T, r *Resources, id, kind string, members ...environment.Member) {
	t.Helper()
	c := environment.Collection{ID: id, Module: kind, Started: time.Now().UTC(), Devices: members}
	if err := environment.Publish(ctx, r.boot.DataRoot(), r.Environment.Name, c); err != nil {
		t.Fatal(err)
	}
}

func TestHandoffRetainsOnlyAttestedMembers(t *testing.T) {
	t.Parallel()
	r := sourceResources(t)
	native := sourceMember(1, "native")
	bad := sourceMember(2, "damaged")
	missing := sourceMember(3, "unreachable")
	outsider := sourceMember(4, "outside")
	round := r.NewCollectionRound(nil, nil)
	calls := 0
	round.produce = func(ctx context.Context, src ObservationSource, output string, hosts []string) (producerResult, error) {
		calls++
		preview := output == ""
		if !slices.Equal(hosts, []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"}) || preview != (calls == 1) {
			t.Fatalf("scope: %q, preview=%v", hosts, preview)
		}
		if preview {
			return producerResult{Targets: []device.Device{native, bad, missing, outsider}}, nil
		}
		at := time.Now().UTC()
		damaged := sourceEvidence(t, bad, at)
		damaged.Projection = nil
		failed := environment.Member{Device: missing, Receipt: cache.Receipt{Device: missing, Source: cache.SourceUnavailable, Failure: failure.CodeUnreachable}, Projection: []byte("{}")}
		publishSource(ctx, t, r, "fabric-run", string(src.Kind), sourceEvidence(t, native, at), damaged, failed, sourceEvidence(t, outsider, at))
		return producerResult{CollectionID: "fabric-run"}, producerError("producer_failed")
	}
	if err := round.prepare(t.Context(), []device.Device{native, bad, missing}, false); err != nil {
		t.Fatal(err)
	}
	rec := round.sources[0]
	if len(rec.DeviceKeys) != 3 || rec.DeviceKeys[native.Mgmt.String()] != cache.DeviceKey(native, native.Labels["view"]) || calls != 2 || rec.CollectionID != "fabric-run" || rec.Status != "partial" || !slices.Equal(rec.Failed, []string{"192.0.2.2", "192.0.2.3"}) || rec.HostFailures["192.0.2.2"] != "invalid_producer_receipt" || rec.HostFailures["192.0.2.3"] != "producer_unreachable" {
		t.Fatalf("per-member receipt: %+v", rec)
	}
	if len(round.snapshots) != 1 || len(round.snapshots[0].Bindings) != 1 || round.snapshots[0].Bindings[0].Device != native.Mgmt {
		t.Fatalf("unselected or invalid observations: %+v", round.snapshots)
	}
	raw, proof, err := round.deviceInputs(t.Context(), native)
	if err != nil || len(proof) != 2 || len(raw.Outputs) != 2 || raw.Outputs[0].Command != "show mac address-table" {
		t.Fatalf("unexpected worker evidence %d %d %v", len(proof), len(raw.Outputs), err)
	}
	for _, d := range []device.Device{bad, missing, outsider, sourceMember(1, "other")} {
		if c, _, err := round.deviceInputs(t.Context(), d); err != nil || !c.Empty() {
			t.Fatalf("credited another identity %s: %v", d.ID, err)
		}
	}
}

func TestCollectionIDPreventsDirectoryFallback(t *testing.T) {
	t.Parallel()
	r := sourceResources(t)
	d := sourceMember(1, "one")
	for _, id := range []string{"fabric-missing", "wireless-run", "../bad"} {
		round := r.NewCollectionRound(nil, nil)
		round.produce = func(ctx context.Context, src ObservationSource, output string, hosts []string) (producerResult, error) {
			if output == "" {
				return producerResult{Targets: []device.Device{d}}, nil
			}
			dir := filepath.Join(output, "legacy")
			return producerResult{CollectionID: id, Path: dir, Receipts: []cache.Receipt{saveSourceMember(ctx, t, dir, d, time.Now().UTC())}}, nil
		}
		if err := round.prepare(t.Context(), []device.Device{d}, false); err != nil || round.sources[0].Status != "failed" || len(round.snapshots) != 0 || len(round.inputs) != 0 {
			t.Fatalf("%q: %+v, %v", id, round.sources, err)
		}
	}
}

func TestPinnedWirelessIsReadOnlyAndNativeOnlySkipsProducers(t *testing.T) {
	t.Parallel()
	r := sourceResources(t)
	d := sourceMember(1, "ac")
	d.Platform = "h3c_wireless"
	at := time.Now().UTC()
	publishSource(t.Context(), t, r, "wireless-old", "wireless", sourceEvidence(t, d, at))
	later := sourceEvidence(t, d, at.Add(-time.Hour))
	publishSource(t.Context(), t, r, "wireless-current", "wireless", later)
	r.Config.ObservationSources = []ObservationSource{{Kind: overlay.Wireless, Name: "campus", CollectionID: "wireless-old"}}
	run := func() *CollectionRound {
		round := r.NewCollectionRound(nil, nil)
		round.produce = func(context.Context, ObservationSource, string, []string) (producerResult, error) {
			t.Fatal("unexpected producer invocation")
			return producerResult{}, nil
		}
		if err := round.prepare(t.Context(), []device.Device{d}, false); err != nil {
			t.Fatal(err)
		}
		return round
	}
	if got := run(); len(got.snapshots) != 1 || !got.snapshots[0].At.Equal(at) || got.snapshots[0].Bindings[0].Origin != "campus" || len(got.inputs) > 0 {
		t.Fatalf("unexpected pinned observations: %+v", got.sources)
	}
	r.Config.ObservationSources[0].CollectionID = "wireless-current"
	if got := run(); len(got.snapshots) > 0 || got.sources[0].Status != "failed" {
		t.Fatalf("accepted stale evidence: %+v", got.sources)
	}
	r.settings.NativeOnly = true
	if got := run(); len(got.snapshots) > 0 || got.sources[0].Status != "not_applicable" {
		t.Fatalf("native-only source: %+v", got.sources)
	}
}

func TestScopedCollectionNeverDelegatesAuthorization(t *testing.T) {
	t.Parallel()
	r := sourceResources(t)
	target := sourceMember(1, "allowed")
	round := r.NewCollectionRound(nil, nil)
	round.produce = func(context.Context, ObservationSource, string, []string) (producerResult, error) {
		t.Fatal("scoped collection launched a subprocess")
		return producerResult{}, nil
	}
	ctx := (operator.Operation{}).WithDeviceAuthorization(t.Context(), func(module string, d device.Device) bool {
		return module == "swtele" && d.ID == target.ID
	})
	for _, dry := range []bool{true, false} {
		if err := round.prepare(ctx, []device.Device{target}, dry); err != nil {
			t.Fatal(err)
		}
		if err := round.prepare(ctx, []device.Device{target, sourceMember(2, "other")}, dry); err == nil {
			t.Fatal("admitted a device outside the managed scope")
		}
	}
}
