package bootstrap

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store/environment"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/vendors"
)

func TestNativeKindProfiles(t *testing.T) {
	t.Parallel()
	for _, platform := range vendors.Platforms() {
		d := device.Device{Platform: platform}
		for _, extra := range []bool{false, true} {
			c := collector{extra: extra}
			defaultPlan := c.Plan(d, nil)
			c.kind = "runtime"
			runtime := c.Plan(d, nil)
			if len(runtime.Commands) == 0 || !slices.Equal(runtime.Commands, defaultPlan.Commands) || len(runtime.ConfigCommands)+len(runtime.Conditional) != 0 {
				t.Errorf("%s: runtime plan mismatch", platform)
			}
			c.kind = "running-config"
			config := c.Plan(d, nil)
			if len(defaultPlan.ConfigCommands) == 0 {
				if len(config.Commands) > 0 {
					t.Errorf("%s: unsupported backup still reads the device", platform)
				}
			} else if len(config.Commands) == 0 || !slices.Equal(config.Commands, nativeMemberProfile(d, extra).byDim[swtele.DimVersion]) || !slices.Equal(config.ConfigCommands, defaultPlan.ConfigCommands) || len(config.Conditional) > 0 {
				t.Errorf("%s: unexpected identity or guarded procedure %v", platform, config)
			}
			c.kind = "invalid"
			if c.forCollection(d) != nil {
				t.Errorf("%s: unknown scope widened the plan", platform)
			}
			c.kind = "both"
			if !reflect.DeepEqual(c.Plan(d, nil), defaultPlan) {
				t.Errorf("%s: scoped collection mutated the default vendor plan", platform)
			}
		}
	}
}

func collectKind(t *testing.T, f onlineFixture, kind string) (workflow.CollectResult, capture.Capture) {
	t.Helper()
	f.c.kind = kind
	sel, err := device.ParseSelector(f.c.inv.all[0].Mgmt.String())
	if err != nil {
		t.Fatal(err)
	}
	var observed capture.Capture
	result, _, err := f.app.Collect(t.Context(), sel, nil, workflow.CollectionEvents{Observe: func(raw capture.Capture) error { observed = raw; return nil }})
	if err != nil || result.Collected != 1 || len(result.Receipts) != 1 || result.View == nil {
		t.Fatalf("%s: collected=%d failures=%v err=%v", kind, result.Collected, result.Failed, err)
	}
	if _, err := environment.AttestedMember(result.Receipts[0], observed); err != nil {
		t.Fatalf("%s: unverifiable raw evidence: %v", kind, err)
	}
	return result, observed
}

const featureConfig = "sysname unit\nbgp 64512\nip vpn-instance blue\nipv6 route-static 2001:db8:: 32 Null0\nreturn"

func TestNativeKindRuntime(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	f.dial.configText = featureConfig
	d := f.c.inv.all[0]
	defaultPlan := f.c.Plan(d, nil)
	result, raw := collectKind(t, f, "runtime")
	if f.dial.configReads != 0 || result.BackedUp != 0 || result.BackupText != nil || !slices.Equal(f.dial.asked, defaultPlan.Commands) {
		t.Fatalf("runtime requested a backup or unexpected commands: %d %v", f.dial.configReads, f.dial.asked)
	}
	if _, err := os.Stat(f.c.configurations); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("runtime touched configuration storage: %v", err)
	}
	if _, ok := raw.Output(defaultPlan.ConfigCommands[0]); ok {
		t.Fatal("runtime returned a configuration")
	}
	for _, dim := range result.Receipts[0].Dimensions {
		if dim.Dimension == swtele.DimConfigBackup {
			t.Fatal("runtime emitted a backup receipt")
		}
	}
	if model := result.View.Ledger.ByMgmt(d.Mgmt); model.Backup != nil || model.Config != nil || !model.Coverage.Complete(swtele.DimCPU) {
		t.Fatal("runtime did not publish CPU evidence independently")
	}
}

func TestNativeKindRunningConfig(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	f.dial.configText = featureConfig
	d := f.c.inv.all[0]
	result, raw := collectKind(t, f, "running-config")
	if f.dial.configReads != 1 || result.BackedUp != 1 || !slices.Equal(f.dial.asked, []string{"display version"}) || len(raw.Outputs) != 2 {
		t.Fatalf("unexpected reads: %d %v", f.dial.configReads, f.dial.asked)
	}
	model := result.View.Ledger.ByMgmt(d.Mgmt)
	if model.Backup == nil || model.Config == nil || model.Config.Hostname != "unit" || model.Coverage.Complete(swtele.DimCPU) {
		t.Fatal("configuration evidence missing or contains stale runtime data")
	}
	rc := result.Receipts[0]
	if len(rc.Dimensions) != 2 || len(result.Partial) != 0 || rc.Failure != "" {
		t.Fatalf("complete backup reported as partial: %+v", rc)
	}
	for _, dim := range rc.Dimensions {
		if !dim.Status.Complete() || dim.Dimension != swtele.DimVersion && dim.Dimension != swtele.DimConfigBackup {
			t.Errorf("unexpected configuration dimension: %+v", dim)
		}
	}
}

func TestNativeKindBothThenRuntime(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	f.dial.configText = featureConfig
	d := f.c.inv.all[0]
	both, _ := collectKind(t, f, "both")
	if both.BackedUp != 1 || f.dial.configReads != 1 || !slices.Contains(f.dial.asked, "display bgp peer ipv4 unicast") || !slices.Contains(f.dial.asked, "display cpu-usage") {
		t.Fatalf("both missed guarded backup or runtime reads: %d %v", f.dial.configReads, f.dial.asked)
	}
	f.c.configurations = ""
	f.dial.asked = nil
	result, _ := collectKind(t, f, "runtime")
	plan := f.c.Plan(d, both.View.Ledger.ByMgmt(d.Mgmt))
	if f.dial.configReads != 1 || len(plan.PreviouslyApplicable) != 0 || !slices.Equal(f.dial.asked, plan.Commands) {
		t.Fatal("runtime performed configuration-dependent reads based on the parent batch")
	}
	if m := result.View.Ledger.ByMgmt(d.Mgmt); m.Config != nil || m.Backup != nil || m.Coverage.Complete(swtele.DimConfigBackup) {
		t.Fatal("runtime claimed the previous configuration")
	}
	previous, err := f.app.Open(t.Context(), both.View.Manifest.Batch, false)
	if err != nil || previous.Ledger.ByMgmt(d.Mgmt).Backup == nil {
		t.Fatal("runtime invalidated the pinned configuration batch")
	}
}

func TestNativeKindRuntimeContinuation(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	d := f.c.inv.all[0]
	f.dial.stopAt = "display link-aggregation verbose"
	result, raw := collectKind(t, f, "runtime")
	if len(f.dial.opened) != 2 || f.dial.configReads != 0 || !slices.Equal(f.dial.asked, f.c.Plan(d, nil).Commands) {
		t.Fatalf("unexpected retry: %d %d %v", len(f.dial.opened), f.dial.configReads, f.dial.asked)
	}
	failed, ok := raw.Output(f.dial.stopAt)
	if !ok || failed.CollectionID == raw.Outputs[len(raw.Outputs)-1].CollectionID || !slices.Contains(result.Partial, d.Mgmt.String()) || result.Receipts[0].Failure != failure.CodeTimeout {
		t.Fatal("retry lost partial status or distinct attempt identities")
	}
}

func TestNativeKindSignedInputsStayInScope(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"running-config", "runtime"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			f := newOnlineFixture(t)
			d := f.c.inv.all[0]
			events := coveredRoundInputs(f, d, time.Now().UTC().Add(-time.Second), true)
			f.c.kind = kind
			plan := f.c.Plan(d, nil)
			result, err := f.c.full(t.Context(), []device.Device{d}, events)
			if err != nil || len(result.Captures) != 1 || len(f.dial.opened) != 0 {
				t.Fatalf("complete inputs unexpectedly needed a session: %v", err)
			}
			if len(result.Captures[0].Outputs) != len(plan.Commands) || result.Receipts[0].Source != cache.SourceReused || result.Backups[d.Mgmt].NotRequested != (kind == "runtime") {
				t.Fatal("shared commands crossed the requested scope")
			}
		})
	}
}

func TestNativeKindBackupFailureIsPartial(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	d := f.c.inv.all[0]
	f.dial.configErr = failure.New(failure.CodeIncomplete, "truncated")
	result, _ := collectKind(t, f, "running-config")
	if !slices.Equal(f.dial.asked, []string{"display version"}) || !slices.Contains(result.Partial, d.Mgmt.String()) || result.BackedUp != 0 {
		t.Fatal("backup failure lost verified identity or widened scope")
	}
	m := result.View.Ledger.ByMgmt(d.Mgmt)
	if m.Backup != nil || m.Config != nil || !m.Coverage.Complete(swtele.DimVersion) || m.Coverage.Status(swtele.DimConfigBackup) != evidence.StatusFailed {
		t.Fatal("failed backup was classified as usable")
	}
}

func TestNativeKindSettingsAndPreview(t *testing.T) {
	t.Parallel()
	ctx, root := t.Context(), t.TempDir()
	for name, data := range map[string]string{
		"swtele.yml":  "inventory: devices.yml\nconfigs: backups\nobservation_sources: [{name: dc, kind: fabric, path: dc}]\n",
		"devices.yml": "devices: [{id: leaf, mgmt: 192.0.2.9, platform: h3c}]\n",
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	env := nboot.Env{Home: root}
	opts := Settings{Path: filepath.Join(root, "swtele.yml"), ReadOnly: true, Query: true}
	for _, kind := range []string{"running-config", "runtime", "both", ""} {
		opts.Kind = kind
		r, err := LoadSettings(ctx, env, opts)
		if err != nil {
			t.Fatal(err)
		}
		if kind == "" || kind == "both" {
			if r.ConfigsDir == "" || len(r.producerSources()) == 0 {
				t.Fatal("default collection lost its configured sources")
			}
			continue
		}
		if r.ConfigsDir != "" || len(r.producerSources()) != 0 {
			t.Fatalf("%s still admits sources outside the native plan", kind)
		}
		plan, err := r.PlanCollection(ctx)
		if err != nil || plan.Kind != kind || len(plan.Devices) != 1 {
			t.Fatalf("%s: invalid preview, got %q %d %v", kind, plan.Kind, len(plan.Devices), err)
		}
		row := plan.Devices[0]
		if (kind == "runtime") != (len(row.ConfigCommands) == 0) || (kind == "running-config") != slices.Equal(row.Commands, []string{"display version"}) {
			t.Fatalf("%s: unexpected preview %+v", kind, row.NativePlan)
		}
	}
	opts.Kind = "invalid"
	if _, err := LoadSettings(ctx, env, opts); !errors.Is(err, nboot.ErrConfig) {
		t.Fatalf("invalid scope admitted: %v", err)
	}
}

func TestNativeKindManagedBoundaries(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newOnlineFixture(t)
	env := nboot.Env{App: App, Environ: map[string]string{"GATEWORK_HOME": t.TempDir()}}
	e := &nboot.Environment{Paths: nboot.EnvironmentPaths{Environment: env.Paths("lab").Environment}, RuntimeTTL: 10 * time.Minute, ConfigTTL: 3 * time.Minute}
	r := &Resources{Environment: e, runtime: f.c}
	f.c.environment = e
	if r.ReuseAge(time.Hour, false) != 10*time.Minute || r.ReuseAge(time.Hour, true) != 3*time.Minute || r.ReuseAge(0, true) != 0 || r.ReuseAge(time.Minute, false) != time.Minute {
		t.Fatal("reuse can bypass environment freshness")
	}
	live, finish, err := nboot.BeginCollection(ctx, e, App, App, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer finish()
	d := f.c.inv.all[0]
	sel, _ := device.ParseSelector(d.Mgmt.String())
	if _, err := f.c.Collect(ctx, sel, nil, workflow.CollectionEvents{}); failure.Primary(err) != failure.CodeBusy {
		t.Fatalf("collection bypassed active publication: %v", err)
	}
	if _, err := f.c.Refresh(ctx, []netip.Addr{d.Mgmt}, []evidence.Dimension{swtele.DimCPU}, workflow.CollectionEvents{}); failure.Primary(err) != failure.CodeBusy {
		t.Fatalf("refresh bypassed active publication: %v", err)
	}
	if _, _, err := r.ReadRuntime(ctx, []device.Device{d}, []evidence.Dimension{swtele.DimCPU}, cache.ModeLive, time.Now, ""); failure.Primary(err) != failure.CodeBusy {
		t.Fatalf("live query bypassed active publication: %v", err)
	}
	if len(f.dial.opened) != 0 {
		t.Fatal("conflicting invocation opened a session")
	}
	if _, done, err := f.c.begin(live); err != nil {
		t.Fatal(err)
	} else {
		done()
	}
	if live.Err() != nil {
		t.Fatal("nested reader canceled its parent job")
	}
}
