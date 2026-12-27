package operator_test

import (
	"database/sql"
	"errors"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/swtele/operator"
)

func TestPinnedPathRetainsOnlySelectedEvidence(t *testing.T) {
	ctx := t.Context()
	p := filepath.Join(t.TempDir(), "lab.sqlite")
	db, err := environment.OpenWriter(ctx, p, "lab")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	d := device.Device{ID: "sw1", Name: "HISTORICAL-SW", Platform: "cisco_nxos", Mgmt: netip.MustParseAddr("192.0.2.8")}
	at := time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)
	rc := cache.Receipt{Device: d, Source: cache.SourceStored, Stored: true}
	o := capture.Output{Command: "show mac address-table", Raw: `* 171 0200.0000.0072 dynamic 0 F F Eth1/7
`, RecordedAt: at}
	m := environment.Member{Device: d, Receipt: rc, Capture: capture.Capture{Host: d.Mgmt, DeviceKey: rc.DeviceKey(), Outputs: []capture.Output{o}}}
	save := func(id string, m environment.Member) {
		t.Helper()
		var commands []cache.CommandReceipt
		for _, o := range m.Capture.Outputs {
			commands = append(commands, cache.CommandReceipt{Command: o.Command, Source: cache.SourceStored, ObservedAt: o.RecordedAt, Digest: o.Digest(), Failure: o.Failure})
		}
		if len(commands) > 0 {
			m.Receipt.Dimensions = []cache.DimensionReceipt{cache.SummarizeCommands("mac", commands)}
		}
		if err := db.Save(ctx, environment.Collection{ID: id, Module: "swtele", Started: at, Finished: at, Devices: []environment.Member{m}}); err != nil {
			t.Fatal(err)
		}
	}
	save("original", m)
	old := o
	old.RecordedAt = at.Add(-time.Hour)
	m.Capture.Outputs = []capture.Output{old, o}
	save("retried", m)
	m.Capture.Outputs[1].Failure = failure.CodeUnreachable
	save("failed-retry", m)
	m.Capture.Outputs = nil
	m.Receipt.Stored = false
	save("later", m)
	trace := func(path, id string, sel device.Selector) operator.CollectionPath {
		t.Helper()
		res, err := operator.TraceCollection(ctx, operator.TraceCollectionRequest{
			DBPath: path, CollectionID: id, Selector: sel,
			Source: "192.0.2.101", Destination: "192.0.2.102", SrcVRF: "a", DstVRF: "b",
		})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	retried := trace(p, "retried", device.Selector{})
	if !slices.Equal(retried.Evidence, []string{environment.ObservationID("retried", rc.DeviceKey(), 1)}) || len(retried.Members) != 1 || !retried.Members[0].FirstObservedAt.Equal(at) {
		t.Fatalf("superseded witness used: %+v", retried)
	}
	if failed := trace(p, "failed-retry", device.Selector{}); len(failed.Evidence) != 0 || failed.Status != "partial" {
		t.Fatalf("failed retry reused old witness: %+v", failed)
	}
	got := trace(p, "original", device.Selector{})
	expected := environment.ObservationID("original", rc.DeviceKey(), 0)
	if got.Status != "partial" || !slices.Contains(got.Evidence, expected) || len(got.Issues) == 0 || len(got.Members) != 1 || got.Members[0].Management != d.Mgmt.String() || !got.Members[0].ObservedAt.Equal(at) {
		t.Fatalf("original: %+v", got)
	}
	later := trace(p, "later", device.Selector{})
	if !slices.Contains(later.Issues, evidence.CollectionGap{Code: "member_incomplete", DeviceKey: rc.DeviceKey()}) {
		t.Fatalf("missing member gap: %+v", later.Issues)
	}
	if len(later.Evidence) != 0 {
		t.Fatal("later run reused old evidence")
	}
	sel, err := device.ParseSelector("site=elsewhere")
	if err != nil {
		t.Fatal(err)
	}
	if len(trace(p, "original", sel).Members) != 0 {
		t.Fatal("selection ignored")
	}
	pub := filepath.Join(t.TempDir(), "lab.sqlite")
	if err := environment.Export(ctx, p, pub, false); err != nil {
		t.Fatal(err)
	}
	if got = trace(pub, "original", device.Selector{}); got.Status != "partial" || !slices.Contains(got.Issues, evidence.CollectionGap{Code: "private_evidence_unavailable"}) {
		t.Fatalf("public export: %+v", got)
	}
	for _, tc := range []struct {
		db, id      string
		sel         device.Selector
		hasEvidence bool
	}{
		{p, "original", device.Selector{}, true}, {p, "later", device.Selector{}, false}, {p, "original", sel, false}, {pub, "original", device.Selector{}, false},
	} {
		loc, err := operator.LocateCollection(ctx, operator.LocateCollectionRequest{DBPath: tc.db, CollectionID: tc.id, Selector: tc.sel, Target: "02:00:00:00:00:72"})
		if err != nil || loc.CollectionID != tc.id || slices.Contains(loc.Evidence, expected) != tc.hasEvidence || !tc.hasEvidence && (loc.Status != "partial" || len(loc.Issues) == 0) {
			t.Fatalf("pinned location: %+v, %v", loc, err)
		}
	}
	if _, err := operator.TraceCollection(ctx, operator.TraceCollectionRequest{
		DBPath: p, CollectionID: "unknown", Source: "192.0.2.101", Destination: "192.0.2.102",
	}); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("unknown collection: %v", err)
	}
}

func TestCollectionSelectionInputs(t *testing.T) {
	t.Parallel()
	found := 0
	for _, op := range operator.OperationsForEnvironment("lab", t.TempDir()) {
		if op.ID != "swtele.collect" && op.ID != "swtele.collect.preview" {
			continue
		}
		fields := op.InputSchema["properties"].(map[string]any)
		for _, key := range []string{"select", "exclude", "native-only"} {
			if _, ok := fields[key]; !ok {
				t.Errorf("%s missing %q", op.ID, key)
			}
		}
		found++
	}
	if found != 2 {
		t.Fatalf("found %d collection operations", found)
	}
}
