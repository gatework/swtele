package bootstrap

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/swtele/adapter/store"
	"github.com/gatework/swtele/internal/workflow"
)

func replayFixture(t *testing.T) (*OfflineEvidence, string) {
	t.Helper()
	f := newOnlineFixture(t)
	ids := f.c.inv.all
	f.dial.configText = "sysname unit\nreturn"
	f.dial.offline[ids[1].Mgmt] = true
	ctx := t.Context()
	c := environment.NewCollection(App, time.Now().UTC())
	var captures []capture.Capture
	sel, _ := device.ParseSelector("site=hq")
	cr, _, err := f.app.Collect(ctx, sel, nil, workflow.CollectionEvents{Observe: func(raw capture.Capture) error {
		captures = append(captures, raw)
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	c.Devices, err = environment.ReceiptMembers(cr.Receipts, captures)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Devices) != 2 || len(cr.Failed) != 1 || cr.BackedUp != 1 {
		t.Fatalf("bad fixture %d/%d/%d", len(c.Devices), len(cr.Failed), cr.BackedUp)
	}
	c.Finished = time.Now().UTC()
	root := t.TempDir()
	if err := environment.Publish(ctx, root, "lab", c); err != nil {
		t.Fatal(err)
	}
	path, err := environment.Path(root, "lab")
	if err != nil {
		t.Fatal(err)
	}
	return &OfflineEvidence{name: "lab", path: path, root: filepath.Join(t.TempDir(), "recovery", "swtele"), loc: time.UTC}, c.ID
}

func TestOfflineRebuildIsolated(t *testing.T) {
	t.Parallel()
	in, id := replayFixture(t)
	ctx := t.Context()
	before, err := os.ReadFile(in.path)
	if err != nil {
		t.Fatal(err)
	}
	report, err := in.Verify(ctx, id)
	if err != nil || !report.Verified || report.Selected != 2 || report.Failed != 1 || report.VerifiedConfigurations != 1 || report.Outputs == 0 {
		t.Fatalf("verify %+v %v", report, err)
	}
	if _, err := os.Stat(in.root); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("verify wrote to output")
	}
	plan, err := in.Rebuild(ctx, id, true)
	if err != nil || !plan.DryRun || plan.LatestUpdated || plan.ProjectionStatus != "planned" || !plan.Verified {
		t.Fatal(plan, err)
	}
	if _, err := os.Stat(in.root); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("dry run created output")
	}
	got, err := in.Rebuild(ctx, id, false)
	if err != nil || got.DryRun || !got.Verified || got.LatestUpdated || got.Decoded != 1 || got.Failed != 1 || got.LedgerBatch == "" || got.Configured != 1 || got.ProjectionStatus != "isolated" || got.Complete+got.Partial+got.Failed != got.Selected {
		t.Fatal(got, err)
	}
	out := filepath.Join(in.root, id, "collections", App)
	if _, err := os.Lstat(filepath.Join(out, "latest")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("recovery published latest")
	}
	st, err := (store.CollectionLayout{Root: out, Batches: filepath.Join(out, "batches")}).Open(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	l, m, err := st.Load(ctx, got.LedgerBatch)
	if err != nil || m.CollectionID != id || m.Parent != "" || len(m.Receipts) != 2 || m.Source != filepath.Join(out, "raw") {
		t.Fatal(m.Source, err)
	}
	if devs := l.Devices(); len(devs) != 1 || devs[0].Backup == nil || devs[0].Config == nil || devs[0].Config.Hostname != "unit" {
		t.Fatal("configuration missing")
	}
	if _, err := in.Rebuild(ctx, id, false); !errors.Is(err, fs.ErrExist) {
		t.Fatal("second rebuild overwrote existing output", err)
	}
	after, err := os.ReadFile(in.path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("input database was modified", err)
	}
}

func TestOfflineRebuildRejectsWrongOrDamagedEvidence(t *testing.T) {
	t.Parallel()
	in, id := replayFixture(t)
	ctx := t.Context()
	in.name = "other"
	if _, err := in.Rebuild(ctx, id, false); !errors.Is(err, environment.ErrReplayUnavailable) {
		t.Fatal(err)
	}
	in.name = "lab"
	if _, err := in.Rebuild(ctx, "../"+id, false); err == nil {
		t.Fatal("path accepted")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := in.Rebuild(canceled, id, false); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := os.Stat(in.root); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("invalid requests created output")
	}
	p, err := in.prepare(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	// A completed write between planning and the start of the read does
	// not overlap the VFS generation checks. Reject stale plan metadata too.
	p.expected.Finished = time.Unix(1, 0).UTC().Format(time.RFC3339Nano)
	if err := p.scan(ctx, nil); !errors.Is(err, environment.ErrGenerationChanged) {
		t.Fatalf("stale plan accepted: %v", err)
	}
	db, err := environment.OpenWriter(ctx, in.path, in.name)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "UPDATE bodies SET body=?", []byte("tampered"))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := in.Verify(ctx, id); err == nil {
		t.Fatal("verified tampered evidence")
	}
	if _, err := in.Rebuild(ctx, id, false); err == nil {
		t.Fatal("published tampered evidence")
	}
	entries, err := os.ReadDir(in.root)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range entries {
		if item.Name() != id+".lock" {
			t.Fatal("staging data leaked after failed read", item.Name())
		}
	}
}

func TestReplayCompleteConfigurationProcedure(t *testing.T) {
	t.Parallel()
	d := device.Device{Platform: "palo_alto"}
	plan := nativeMemberProfile(d, false)
	if plan == nil || len(plan.config) != 6 {
		t.Fatal("missing guarded configuration procedure")
	}
	var raw capture.Capture
	now := time.Now().Add(-time.Minute)
	for i, cmd := range plan.config {
		body := ""
		if i == 3 {
			body = "set deviceconfig system hostname test"
		}
		raw.Outputs = append(raw.Outputs, capture.Output{Command: cmd, Raw: cmd + "\n" + body + "\n#", Prompt: "#", RecordedAt: now.Add(time.Duration(i) * time.Second), CollectionID: "one-session"})
	}
	if text, err := verifyProcedure(t.Context(), d, plan, raw); err != nil || text != "set deviceconfig system hostname test" {
		t.Fatal("complete procedure rejected", err)
	}
	raw.Outputs[5].CollectionID = "different-session"
	if _, err := verifyProcedure(t.Context(), d, plan, raw); err == nil {
		t.Fatal("mixed sessions accepted")
	}
	raw.Outputs[5].CollectionID = "one-session"
	raw.Outputs[5].Raw = "show config diff\nchanged\n#"
	if _, err := verifyProcedure(t.Context(), d, plan, raw); err == nil {
		t.Fatal("candidate accepted as running configuration")
	}
	raw.Outputs = raw.Outputs[:5]
	if _, err := verifyProcedure(t.Context(), d, plan, raw); err == nil {
		t.Fatal("missing guard accepted")
	}
}
