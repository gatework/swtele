package cli

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store/environment"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
)

func TestReceiptRequiresMatchingObservation(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	id := device.Device{Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "nxos", Labels: map[string]string{"view": "blue"}}
	d := swtele.New(id, at)
	d.L3.ARP = []swtele.ARPEntry{{MAC: swtele.MAC{2, 0, 0, 0, 0, 7}, IP: netip.MustParseAddr("192.0.2.7")}}
	d.Observe(swtele.DimARP, evidence.StatusComplete)
	d.Collect(swtele.DimARP, at)
	member := environment.Member{Device: id, Receipt: cache.Receipt{
		Device: id, Stored: true,
		Dimensions: []cache.DimensionReceipt{{Dimension: swtele.DimARP, Status: evidence.StatusComplete, ObservedAt: at}},
	}}
	if got := collectionLocations("run", &member, d); len(got) != 1 {
		t.Fatalf("missing matching binding: %+v", got)
	}
	member.Device = id.Clone()
	member.Device.Labels["view"] = "green"
	member.Receipt.Device = member.Device
	if got := collectionLocations("run", &member, d); len(got) != 0 {
		t.Fatalf("foreign binding: %+v", got)
	}
	l := ledger.New("run", at, []*swtele.Device{d})
	m := ledger.Manifest{Devices: []string{id.Mgmt.String()}, Receipts: []cache.Receipt{member.Receipt}}
	rows := observedMembers(l, m, device.Selector{})
	got := rows[id.Mgmt]
	if !got.Observed.IsZero() || got.Collected != 0 || got.Gap != "no_observation" {
		t.Fatalf("foreign observations entered status: %+v", got)
	}
}

func TestPublishCollectionMarksEnvironmentCommitOnlyAfterSuccess(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	var spool environment.CaptureSpool
	c := environment.NewCollection("swtele", time.Now())
	c.Finished = time.Now()
	original := []cache.Receipt{{Device: device.Device{ID: "edge", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "h3c"}, Source: cache.SourceUnavailable, Failure: failure.CodeTimeout}}
	run := workflow.CollectResult{Receipts: original}
	if err := publishCollection(t.Context(), root, "../invalid", c, &spool, &run); err == nil || run.Receipts[0].BatchStored {
		t.Fatalf("failed commit: %v", err)
	}
	if err := publishCollection(t.Context(), root, "lab", c, &spool, &run); err != nil {
		t.Fatal(err)
	}
	if original[0].BatchStored || !run.Receipts[0].BatchStored || run.Receipts[0].Stored {
		t.Fatalf("mixed storage outcomes: before=%+v after=%+v", original, run.Receipts)
	}
}
