package bootstrap

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
)

func TestConfigImportsKeepFileTimeOutOfObservations(t *testing.T) {
	// The two source types publish sequentially to the same ledger.
	ctx, dir := t.Context(), t.TempDir()
	f := newOnlineFixture(t)
	d := f.c.inv.all[0]
	sel, err := device.ParseSelector(d.Mgmt.String())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, d.Mgmt.String()+".cfg"), []byte("sysname leaf\nreturn"), 0600); err != nil {
		t.Fatal(err)
	}
	external, err := Configs(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	inv, _ := device.New([]device.Device{d})
	_, set, err := snapshot.ImportSet(ctx, filepath.Join(t.TempDir(), "cache"), "lab", inv, dir, false)
	if err != nil {
		t.Fatal(err)
	}
	pinned := &configSet{set: set, members: map[netip.Addr]snapshot.Member{d.Mgmt: set.Manifest.Members[0]}}
	other := d.Clone()
	other.ID = "replacement"
	if b, _, err := pinned.ConfigFor(ctx, other); failure.Primary(err) != failure.CodeDrifted || b.Text != "" {
		t.Fatalf("snapshot for previous device accepted: %v", err)
	}
	for _, tc := range []struct {
		name string
		cfg  workflow.Configs
	}{
		{ledger.ConfigSourceExternal, external},
		{ledger.ConfigSourceSnapshot, pinned},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ir, err := f.app.Build(ctx, f.source, tc.cfg, sel, ledger.Manifest{})
			if err != nil || ir.Configured != 1 {
				t.Fatalf("configured=%d err=%v", ir.Configured, err)
			}
			v, err := f.app.Open(ctx, ir.Manifest.Batch, false)
			if err != nil {
				t.Fatal(err)
			}
			model := v.Ledger.ByMgmt(d.Mgmt)
			if model.Config == nil || model.Config.Source != tc.name || model.Config.TimeBasis != "file_mtime" || model.Config.At.IsZero() ||
				!model.CollectedAt(swtele.DimConfig).IsZero() || model.Backup != nil {
				t.Fatal("file timestamp lost or promoted to an observation")
			}
			round := v.Manifest.Round()
			if round.Status(model, swtele.DimConfig) != evidence.StatusPartial || round.Coverage(model).Status(swtele.DimConfig) != evidence.StatusPartial {
				t.Fatal("unobserved intent reached the assessment as complete")
			}
		})
	}
}
