package bootstrap

import (
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
)

func TestInterruptedCommandPlanSurvivesRefreshAndReplay(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	ctx := t.Context()
	f.app.Retain = 1
	h := f.c.inv.all[0].Mgmt
	sel, err := device.ParseSelector(h.String())
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Add(-20 * time.Minute)
	f.dial.stopAt, f.dial.at = "display link-aggregation verbose", at
	f.dial.failOpen = 2 // The follow-up session is also unavailable.
	f.dial.own = map[string]string{
		"display interface":            "GigabitEthernet1/0/1\nCurrent state: UP\n",
		"display interface brief down": "Interface            Link Cause\n",
	}
	round, _, err := f.app.Collect(ctx, sel, nil, workflow.CollectionEvents{})
	if err != nil || len(round.Partial) != 1 || len(round.Receipts) != 1 {
		t.Fatalf("interrupted collect: partial %v, receipts %d, error %v", round.Partial, len(round.Receipts), err)
	}
	dimension := func(rc cache.Receipt, dim evidence.Dimension) cache.DimensionReceipt {
		t.Helper()
		for _, obs := range rc.Dimensions {
			if obs.Dimension == dim {
				return obs
			}
		}
		t.Fatalf("missing %s evidence", dim)
		return cache.DimensionReceipt{}
	}
	original := dimension(round.Receipts[0], swtele.DimInterfaces)
	if original.Status != evidence.StatusPartial || !original.ObservedAt.Equal(at) ||
		!slices.ContainsFunc(original.Commands, func(c cache.CommandReceipt) bool { return c.Source == cache.SourceUnavailable }) {
		t.Fatalf("incomplete interface command plan: %+v", original)
	}
	dims := []evidence.Dimension{swtele.DimInterfaces}
	open := func() *workflow.View {
		t.Helper()
		v, err := f.app.Open(ctx, "", false)
		if err != nil {
			t.Fatal(err)
		}
		d := v.Ledger.Device(h.String())
		rc := workflow.StoredReceipt(d, cache.SourceStored, dims)
		got := dimension(rc, swtele.DimInterfaces)
		if rc.Stored || rc.BatchStored || d.Coverage.Status(swtele.DimInterfaces) != evidence.StatusPartial ||
			got.Status != original.Status || !got.ObservedAt.Equal(at) || len(got.Commands) != len(original.Commands) {
			t.Fatalf("batch %s stored interfaces: %+v", v.Manifest.Batch, got)
		}
		for i, cmd := range original.Commands {
			want := cmd
			if want.Source == cache.SourceCollected {
				want.Source = cache.SourceStored
			}
			if got.Commands[i] != want {
				t.Fatalf("stored command %+v, want %+v", got.Commands[i], want)
			}
		}
		return v
	}
	v := open()
	f.dial.stopAt = "display interface brief down"
	if live, err := f.app.Live(ctx, []*swtele.Device{v.Ledger.ByMgmt(h)}, dims); err == nil || live != nil {
		t.Fatalf("failed interface dimension should not produce a live result: %v", err)
	}
	f.dial.stopAt, f.dial.at = "", at.Add(time.Minute)
	for _, id := range f.c.inv.all[:2] {
		// Both a selective refresh of the affected device and an unrelated
		// host's publication must leave the original partial observation intact.
		res, _, err := f.app.Refresh(ctx, v, workflow.RefreshRequest{
			Devices: []*swtele.Device{v.Ledger.Device(id.Mgmt.String())}, Dims: []evidence.Dimension{swtele.DimCPU},
		})
		if err != nil || res.Batch == "" || len(res.Receipts) != 1 || len(res.Receipts[0].Dimensions) != 1 {
			t.Fatalf("CPU refresh for %s: %+v, %v", id.Mgmt, res, err)
		}
		v = open()
	}
	f.dial.asked = nil
	req := workflow.RefreshRequest{Devices: []*swtele.Device{v.Ledger.Device(h.String())}, Dims: []evidence.Dimension{swtele.DimCPU}, MaxAge: time.Hour}
	res, _, err := f.app.Refresh(ctx, v, req)
	if err != nil || len(res.Fresh) != 1 || len(f.dial.asked) > 0 {
		t.Fatalf("complete CPU reuse: %+v, %v", res, err)
	}
	cpu := dimension(res.Receipts[0], swtele.DimCPU)
	if cpu.Source != cache.SourceReused || !cpu.ObservedAt.Equal(f.dial.at) || len(cpu.Commands) != 1 ||
		cpu.Commands[0].Source != cache.SourceReused || cpu.Commands[0].Digest == "" {
		t.Fatalf("reused CPU: %+v", cpu)
	}
	req.Dims, f.dial.at = dims, at.Add(2*time.Minute)
	res, _, err = f.app.Refresh(ctx, v, req)
	if err != nil || res.Batch == "" || len(res.Fresh) != 0 || len(res.Partial) != 0 || len(res.Refreshed) != 1 ||
		len(res.Receipts) != 1 || len(f.dial.asked) != len(original.Commands) ||
		!dimension(res.Receipts[0], swtele.DimInterfaces).Status.Complete() {
		t.Fatalf("interface retry: %+v, commands %v, error %v", res, f.dial.asked, err)
	}
	replay, err := f.app.Open(ctx, res.Batch, false)
	if err != nil {
		t.Fatal(err)
	}
	d := replay.Ledger.ByMgmt(h)
	if d == nil {
		t.Fatalf("batch %s lost the refreshed device", res.Batch)
	}
	got := dimension(workflow.StoredReceipt(d, cache.SourceStored, dims), swtele.DimInterfaces)
	port := d.Interfaces.Get("GE1/0/1")
	if !got.Status.Complete() || !got.ObservedAt.Equal(f.dial.at) || port == nil || port.Oper != swtele.StateUp {
		t.Fatalf("batch %s replayed interfaces: %+v, port %+v", res.Batch, got, port)
	}
}

func TestSharedCommandKeepsCurrentAndStoredEvidenceSeparate(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	h := f.c.inv.all[0].Mgmt.String()
	old := f.parent.Ledger.Device(h)
	at := time.Now().UTC().Add(-time.Minute)
	f.dial.at = at
	f.dial.own = map[string]string{"display interface": "GigabitEthernet1/0/1\nCurrent state: UP\n"}
	res, v, err := f.app.Refresh(t.Context(), f.parent, workflow.RefreshRequest{
		Devices: []*swtele.Device{old}, Dims: []evidence.Dimension{swtele.DimAddresses},
	})
	if err != nil || len(res.Current) != 1 || len(res.Receipts) != 1 || len(res.Receipts[0].Dimensions) != 1 ||
		res.Receipts[0].Dimensions[0].Dimension != swtele.DimAddresses {
		t.Fatalf("address attempt: %+v, %v", res, err)
	}
	current := res.Current[0].Acquisition[swtele.DimInterfaces]
	saved := v.Ledger.Device(h).Acquisition[swtele.DimInterfaces]
	if current.Status != evidence.StatusPartial || !current.ObservedAt.Equal(at) ||
		saved.Status != evidence.StatusPartial || !saved.ObservedAt.Equal(old.Collected[swtele.DimInterfaces]) {
		t.Fatalf("shared interface evidence: current %+v, saved %+v", current, saved)
	}
	for _, obs := range []cache.DimensionReceipt{current, saved} {
		index := slices.IndexFunc(obs.Commands, func(cmd cache.CommandReceipt) bool { return cmd.Command == "display interface brief" })
		if index < 0 {
			t.Fatal("interface plan omitted its brief command")
		}
		cmd := obs.Commands[index]
		if obs.ObservedAt.Equal(at) && (cmd.Source != cache.SourceUnavailable || cmd.Digest != "") ||
			!obs.ObservedAt.Equal(at) && (cmd.Source != cache.SourceStored || cmd.Digest == "") {
			t.Fatalf("inherited interface brief: %+v", cmd)
		}
	}
}
