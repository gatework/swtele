package bootstrap

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/inventory"
	"github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/swtele/adapter/observations"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/overlay"
)

func sourceMember(last byte, id string) device.Device {
	return device.Device{ID: id, Mgmt: netip.AddrFrom4([4]byte{192, 0, 2, last}), Platform: "cisco_nxos", Labels: map[string]string{"view": "fabric"}}
}

func saveSourceMember(ctx context.Context, t *testing.T, root string, d device.Device, at time.Time) cache.Receipt {
	t.Helper()
	cmd := "show mac address-table"
	o := capture.Output{Command: cmd, Raw: "VLAN MAC Address Type age Secure NTFY Ports\n*  101 0200.0000.0001 dynamic 0 F F Eth1/4\n", RecordedAt: at}
	ignored := capture.Output{Command: "show an unrelated huge table", Raw: "discard", RecordedAt: at}
	config := capture.Output{Command: "show running-config", Raw: "hostname leaf\n", RecordedAt: at}
	c := capture.Capture{DeviceKey: cache.DeviceKey(d, d.Labels["view"]), Host: d.Mgmt, Outputs: []capture.Output{o, ignored, config}}
	if err := snapshot.WriteExport(ctx, filepath.Join(root, d.Mgmt.String()), "default", d, c); err != nil {
		t.Fatal(err)
	}
	receipt := cache.Receipt{Device: d, Source: cache.SourceCollected}
	dim := cache.DimensionReceipt{Dimension: "commands", Status: evidence.StatusComplete}
	for _, v := range c.Outputs {
		dim.Commands = append(dim.Commands, cache.CommandReceipt{Command: v.Command, Source: cache.SourceCollected, Digest: v.Digest(), ObservedAt: at})
	}
	receipt.Dimensions = []cache.DimensionReceipt{dim}
	return receipt
}

func TestProducerSelectionAndOfflinePlan(t *testing.T) {
	t.Parallel()
	r := &Resources{Data: filepath.Join(t.TempDir(), "no-writes"), Config: Config{ObservationSources: []ObservationSource{{Kind: overlay.Fabric, Name: "dc"}}}}
	good := sourceMember(1, "inventory")
	member := sourceMember(1, "logical-switch")
	other := sourceMember(2, "differing-view")
	other.Labels["view"] = "other"
	unmatched := sourceMember(8, "not-selected")
	var calls int
	plan := r.NewCollectionRound(nil, nil)
	plan.produce = func(_ context.Context, _ ObservationSource, output string, hosts []string) (producerResult, error) {
		calls++
		if output != "" || !slices.Equal(hosts, []string{"192.0.2.1", "192.0.2.2"}) {
			t.Fatalf("preview widened its scope: %q %v", output, hosts)
		}
		return producerResult{Targets: []device.Device{member, other, unmatched}}, nil
	}
	if err := plan.prepare(t.Context(), []device.Device{good, sourceMember(2, "inventory-2")}, true); err != nil {
		t.Fatal(err)
	}
	if calls != 1 || len(plan.sources) != 2 || plan.sources[0].Status != "planned" || !slices.Equal(plan.sources[0].Hosts, []string{"192.0.2.1"}) || plan.sources[1].Reason != "not_configured" {
		t.Fatalf("scope %+v, calls %d", plan.sources, calls)
	}
	ac := sourceMember(3, "ac")
	ac.Platform = "h3c_wireless"
	none := r.NewCollectionRound(nil, nil)
	none.produce = plan.produce
	if err := none.prepare(t.Context(), []device.Device{ac}, false); err != nil || calls != 1 || none.sources[0].Reason != "outside_selection" {
		t.Fatalf("unrelated producer ran: %d / %+v / %v", calls, none.sources, err)
	}
	if _, err := os.Stat(r.Data); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("preview wrote data: %v", err)
	}
}

func TestProducerKeepsVerifiedMembersAcrossPartialRun(t *testing.T) {
	t.Parallel()
	caseRoot := t.TempDir()
	at := time.Now().UTC()
	native := sourceMember(1, "native")
	logical := sourceMember(2, "logical")
	bad := sourceMember(3, "bad")
	missing := sourceMember(4, "unreachable")
	outsider := sourceMember(5, "unselected")
	chosen := map[netip.Addr]device.Device{native.Mgmt: native, logical.Mgmt: logical, bad.Mgmt: bad, missing.Mgmt: missing}
	selected := map[netip.Addr]device.Device{native.Mgmt: native, logical.Mgmt: sourceMember(2, "physical"), bad.Mgmt: bad, missing.Mgmt: missing}
	rec := ledger.CollectionSource{Name: "fabric", Kind: "fabric", Hosts: []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"}}
	receipts := []cache.Receipt{saveSourceMember(t.Context(), t, caseRoot, native, at), saveSourceMember(t.Context(), t, caseRoot, logical, at),
		saveSourceMember(t.Context(), t, caseRoot, bad, at), {Device: missing, Source: cache.SourceUnavailable, Failure: failure.CodeUnreachable}, saveSourceMember(t.Context(), t, caseRoot, outsider, at)}
	receipts[2].Dimensions[0].Commands[0].Digest = evidence.DigestString("different")
	r := (&Resources{}).NewCollectionRound(nil, nil)
	// Pass the canonical directory as the real producer protocol does.
	dir, err := filepath.EvalSymlinks(caseRoot)
	if err != nil {
		t.Fatal(err)
	}
	r.consumeExport(t.Context(), &rec, overlay.Fabric, dir, producerResult{Receipts: receipts}, chosen, selected, at.Add(-time.Second), at.Add(time.Second))
	if rec.Status != "partial" || !slices.Equal(rec.Failed, []string{"192.0.2.3", "192.0.2.4"}) || rec.HostFailures["192.0.2.3"] != "invalid_producer_receipt" || rec.HostFailures["192.0.2.4"] != "producer_unreachable" {
		t.Fatalf("per-member receipt: %+v", rec)
	}
	if len(r.snapshots) != 1 || len(r.snapshots[0].Bindings) != 2 {
		t.Fatalf("expected verified observations from two members")
	}
	raw, proof, err := r.deviceInputs(t.Context(), native)
	if err != nil || len(proof) != 2 || len(raw.Outputs) != 2 || raw.Outputs[0].Command != "show mac address-table" {
		t.Fatalf("native worker accepted a missing or unrelated command: %d %d %v", len(proof), len(raw.Outputs), err)
	}
	other, _, err := r.deviceInputs(t.Context(), selected[logical.Mgmt])
	if err != nil || !other.Empty() {
		t.Fatalf("logical Fabric identity was credited to physical switch: %v", err)
	}
	receipt := receipts[0].Dimensions[0].Commands[0]
	c := capture.Capture{Host: native.Mgmt, DeviceKey: receipts[0].DeviceKey(), Outputs: []capture.Output{{Command: receipt.Command, RecordedAt: at.Add(time.Minute), Raw: raw.Outputs[0].Raw}}}
	if err := snapshot.WriteExport(t.Context(), filepath.Join(dir, native.Mgmt.String()), "default", native, c); err != nil {
		t.Fatal(err)
	}
	changed, _, err := r.deviceInputs(t.Context(), native)
	if err != nil || !changed.Empty() {
		t.Fatalf("worker reused an altered timestamp: %v", err)
	}
}

func TestProducerExportBoundaries(t *testing.T) {
	t.Parallel()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	other := t.TempDir()
	batch := filepath.Join(root, "batch")
	if err := os.Mkdir(batch, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, filepath.Join(root, "redirect")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(batch, filepath.Join(root, "latest")); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{root, filepath.Join(root, "latest"), other, filepath.Join(root, "redirect"), filepath.Join(batch, "nested"), "batch"} {
		if _, ok := fixedExport(root, bad); ok {
			t.Errorf("accepted unintended batch %q", bad)
		}
	}
	if _, ok := fixedExport(root, batch); !ok {
		t.Error("refused legitimate producer batch")
	}
	d := sourceMember(1, "cap")
	saveSourceMember(t.Context(), t, batch, d, time.Now())
	hostDir := filepath.Join(batch, d.Mgmt.String())
	if err := os.Symlink(filepath.Join(other, "unrelated"), filepath.Join(hostDir, "foreign.output")); err != nil {
		t.Fatal(err)
	}
	if _, err := observations.ReadDevice(t.Context(), hostDir, overlay.Fabric, true, nil); err == nil {
		t.Fatal("producer symlink was accepted as device evidence")
	}
	fake := filepath.Join(root, "fabric")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := producerExecutable(ObservationSource{Kind: overlay.Fabric, Executable: fake}, ""); err == nil {
		t.Fatal("unrelated executable accepted as a producer")
	}
}

func TestNetdiscoOnlyCollectionPlanHasPendingScope(t *testing.T) {
	t.Parallel()
	r := &Resources{Data: filepath.Join(t.TempDir(), "unwritten"), Config: Config{Netdisco: &inventory.NetdiscoConfig{},
		ObservationSources: []ObservationSource{{Kind: overlay.Wireless, Name: "controllers"}}}}
	plan, err := r.PlanCollection(t.Context(), device.Selector{})
	if err != nil || len(plan.Devices) != 0 || len(plan.Sources) != 3 || plan.Sources[0].Reason != "inventory_sync" ||
		plan.Sources[1].Reason != "inventory_pending" || plan.Sources[2].Reason != "not_configured" {
		t.Fatalf("pending inventory: %+v %v", plan, err)
	}
	if _, err := os.Stat(r.Data); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("preview materialized inventory: %v", err)
	}
}

func TestStaticCollectionReportsStaleMembers(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	good, stale := sourceMember(1, "good"), sourceMember(2, "old")
	saveSourceMember(t.Context(), t, dir, good, time.Now().Add(-time.Minute))
	saveSourceMember(t.Context(), t, dir, stale, time.Now().Add(-time.Hour))
	r := (&Resources{Config: Config{ObservationSkew: 5 * time.Minute}}).NewCollectionRound(nil, nil)
	rec := ledger.CollectionSource{Name: "archive", Kind: "fabric"}
	r.readStatic(t.Context(), ObservationSource{Name: rec.Name, Kind: overlay.Fabric, Path: dir}, map[netip.Addr]device.Device{good.Mgmt: good, stale.Mgmt: stale}, false, &rec)
	if len(r.snapshots) != 1 || len(r.snapshots[0].Bindings) != 1 || rec.HostFailures[stale.Mgmt.String()] != "stale_export" || len(r.inputs) != 0 {
		t.Fatalf("static timestamps or reuse: %+v", rec)
	}
}

func TestFabricProjectionChecksConfiguredFeatures(t *testing.T) {
	t.Parallel()
	host := sourceMember(1, "leaf")
	now := time.Now().UTC()
	for _, tc := range []struct {
		config string
		ready  bool
	}{{"hostname leaf\n", true}, {"hostname leaf\nvpc domain 42\n", false}} {
		dir := t.TempDir()
		saveSourceMember(t.Context(), t, dir, host, now)
		c, err := observations.ReadDevice(t.Context(), filepath.Join(dir, host.Mgmt.String()), overlay.Fabric, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		for i := range c.Outputs {
			if c.Outputs[i].Command == "show running-config" {
				c.Outputs[i].Raw = tc.config
			}
		}
		s := overlay.Snapshot{Kind: overlay.Fabric}
		usable, complete := observations.AppendDevice(t.Context(), &s, c)
		if !usable || complete != tc.ready {
			t.Fatalf("conditional fabric coverage: usable=%t, complete=%t, want %t", usable, complete, tc.ready)
		}
	}
}

func TestProducerRequiresOneScopedV2Operation(t *testing.T) {
	t.Parallel()
	const valid = `{"schema":"gatework.operation.v2","operation":"fabric.collect","result_version":1,"request_id":"request","status":"ok","result":{"targets":[]},"evidence":[],"issues":[],"next_actions":[]}`
	if doc, status, err := decodeProducer(strings.NewReader(valid), overlay.Fabric, true); err != nil || status != "ok" || doc.Targets == nil {
		t.Fatalf("valid preview: %s %v", status, err)
	}
	for _, invalid := range []string{
		`{"result":{"targets":[]}}`,
		strings.Replace(valid, "fabric.collect", "wireless.collect", 1),
		strings.Replace(valid, "operation.v2", "operation.v1", 1),
		strings.Replace(valid, `"result_version":1`, `"result_version":2`, 1),
		strings.Replace(valid, `"request"`, `""`, 1),
		strings.Replace(valid, `"status":"ok"`, `"status":"failed"`, 1),
		strings.Replace(valid, `"evidence":[]`, `"evidence":null`, 1),
		strings.Replace(valid, `"operation":`, `"operation":"other","operation":`, 1),
		valid + valid,
	} {
		if result, _, err := decodeProducer(strings.NewReader(invalid), overlay.Fabric, true); err == nil || result.Targets != nil {
			t.Fatal("malformed preview admitted")
		}
	}
	partial := strings.NewReplacer(`"ok"`, `"partial"`, `"targets":[]`, `"path":"/tmp/test"`).Replace(valid)
	if doc, status, err := decodeProducer(strings.NewReader(partial), overlay.Fabric, false); err != nil || status != "partial" || doc.Path == "" {
		t.Fatalf("valid partial: %s %v", status, err)
	}
}

func TestStaticExportBoundToSelectedMemberAndEnvironment(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	d := sourceMember(7, "leaf")
	saveSourceMember(t.Context(), t, root, d, time.Now().Add(-time.Minute))
	src := ObservationSource{Name: "dc", Kind: overlay.Fabric, Path: root}
	for _, tc := range []struct {
		name  string
		setup func(*Resources, *device.Device)
	}{
		{"different inventory ID", func(_ *Resources, d *device.Device) { d.ID = "another" }},
		{"different platform", func(_ *Resources, d *device.Device) { d.Platform = "h3c" }},
		{"different view", func(_ *Resources, d *device.Device) { d.Labels["view"] = "other" }},
		{"different environment", func(r *Resources, _ *device.Device) {
			r.boot.Environ = map[string]string{"GATEWORK_ENVIRONMENT": "other"}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			member := d.Clone()
			r := &Resources{}
			tc.setup(r, &member)
			sel := map[netip.Addr]device.Device{d.Mgmt: member}
			round := r.NewCollectionRound(nil, nil)
			rec := ledger.CollectionSource{Name: src.Name, Kind: string(src.Kind)}
			round.readStatic(t.Context(), src, sel, false, &rec)
			if rec.Status != "failed" || len(round.snapshots) != 0 {
				t.Fatal("unverified export admitted in live collection")
			}
			if _, err := r.readConfiguredExport(t.Context(), src, sel); err == nil {
				t.Fatal("unverified export admitted in offline build")
			}
		})
	}
}
