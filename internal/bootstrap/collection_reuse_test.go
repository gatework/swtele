package bootstrap

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/vendors"
)

// This fixture isolates freshness and raw integrity from individual vendor grammars.
type completeFixtureDecoder struct{ decoder }

func (completeFixtureDecoder) Decode(_ context.Context, d device.Device, raw capture.Capture) (*swtele.Device, error) {
	dev := swtele.New(d, raw.RecordedAt())
	for _, o := range raw.Outputs {
		for _, dim := range vendors.CommandDimensions(d.Platform, o.Command) {
			dev.Observe(dim, evidence.StatusComplete)
			dev.Collect(dim, o.RecordedAt)
		}
	}
	return dev, nil
}

func TestReusableCollectionRequiresCompletePinnedRuntimeAndConfiguration(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	f.app.Decoder = completeFixtureDecoder{decoder{loc: time.UTC}}
	d := f.c.inv.all[0]
	sel, _ := device.ParseSelector(d.Mgmt.String())
	now := time.Now().UTC()
	f.dial.at = now.Add(-time.Second)
	cr, ir, err := f.app.Collect(t.Context(), sel, nil, workflow.CollectionEvents{})
	if err != nil || len(cr.Partial) != 0 {
		t.Fatalf("fixture is not completely observed: partial=%v error=%v", cr.Partial, err)
	}
	r := Resources{Data: filepath.Dir(f.c.raw.Root()), runtime: f.c, App: f.app}
	want := ir.Manifest.Batch
	reuse := func(duration time.Duration, at time.Time, expected string) {
		t.Helper()
		got, err := r.ReusableCollection(t.Context(), sel, duration, at)
		if err != nil || got != expected {
			t.Fatalf("reuse at %s age %s: %q, want %q error=%v", at, duration, got, expected, err)
		}
	}
	reuse(time.Minute, now, want)
	reuse(time.Microsecond, now, "")
	reuse(time.Minute, now.Add(-time.Hour), "")
	// An explicit full-batch age is still bounded by the fastest dimension.
	env := nboot.Env{App: App, Environ: map[string]string{"GATEWORK_HOME": t.TempDir()}}
	r.Environment = &nboot.Environment{Paths: nboot.EnvironmentPaths{Environment: env.Paths("lab").Environment},
		RuntimeTTL: 2 * time.Hour, ConfigTTL: 48 * time.Hour}
	at := f.dial.at
	reuse(time.Hour, at.Add(30*time.Minute), want)
	reuse(time.Hour, at.Add(30*time.Minute+time.Nanosecond), "")
	fast := 45 * time.Minute
	r.Environment.Freshness.Fast = &fast
	reuse(time.Hour, at.Add(40*time.Minute), want)
	reuse(time.Hour, at.Add(46*time.Minute), "")
	reuse(5*time.Minute, at.Add(6*time.Minute), "")
	reuse(0, now, "")
	if age := r.ReuseAge(time.Hour, false); age != time.Hour {
		t.Fatalf("full-batch limit applied to individual dimensions: %v", age)
	}
	r.Environment = nil
	b := cr.View.Ledger.ByMgmt(d.Mgmt).Backup
	rawPath := filepath.Join(r.Data, "configurations", "procedures", string(b.Procedure), d.Mgmt.String())
	paths, err := filepath.Glob(filepath.Join(rawPath, "*.txt"))
	if err != nil || len(paths) != 1 {
		t.Fatal("configuration wire input missing")
	}
	original, err := os.ReadFile(paths[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths[0], []byte("corrupted"), 0600); err != nil {
		t.Fatal(err)
	}
	if id, err := r.ReusableCollection(t.Context(), sel, time.Minute, now); id != "" || failure.Primary(err) != failure.CodeStorage {
		t.Fatalf("corrupt proof triggered silent network fallback: id=%q err=%v", id, err)
	}
	if err := os.WriteFile(paths[0], original, 0600); err != nil {
		t.Fatal(err)
	}
	reuse(time.Minute, now, want)
	got, _, err := f.c.raw.Load(t.Context(), d.Mgmt)
	if err != nil {
		t.Fatal(err)
	}
	got.Outputs[0].RecordedAt = now.Add(-time.Hour)
	if err := f.c.raw.Save(t.Context(), got); err != nil {
		t.Fatal(err)
	}
	reuse(time.Minute, now, "")
}
