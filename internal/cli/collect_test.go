package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/capture"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	nsnap "github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
)

// oneHostRound supplies only the selected device's new answers.
type oneHostRound struct {
	failed  []string
	partial []string
	source  workflow.Source
	input   capture.Capture
}

func (o oneHostRound) Source() workflow.Source { return o.source }
func (o oneHostRound) Collect(_ context.Context, _ device.Selector, _ *ledger.Ledger, events workflow.CollectionEvents) (workflow.CollectResult, error) {
	if events.Targets != nil {
		events.Targets(1)
		events.Started(o.input.Host)
		events.Finished(o.input.Host, true)
	}
	return workflow.CollectResult{Devices: 1 + len(o.failed), Failed: o.failed, Partial: o.partial, Collected: 1, Captures: []capture.Capture{o.input}}, nil
}
func (o oneHostRound) Refresh(ctx context.Context, _ []netip.Addr, _ []evidence.Dimension, events workflow.CollectionEvents) (workflow.CollectResult, error) {
	return o.Collect(ctx, device.Selector{}, nil, events)
}
func (oneHostRound) Dimensions(string) []evidence.Dimension {
	return []evidence.Dimension{swtele.DimCPU}
}

func (oneHostRound) Commands(_ device.Device, dim evidence.Dimension) []string {
	if dim == swtele.DimCPU {
		return []string{"display cpu-usage"}
	}
	return nil
}

func TestCLIRefreshAndScopedWatch(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	var out, diag bytes.Buffer
	a := &app{env: Env{Home: t.TempDir(), Now: time.Now, Stdout: &out, Stderr: &diag}}
	r, err := a.load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().Add(-24 * time.Hour).UTC()
	online := refreshInputs(t, at)

	run := func(args ...string) string {
		t.Helper()
		out.Reset()
		diag.Reset()
		cmd := a.root() //nolint:contextcheck // Cobra passes the ExecuteContext context to each command.
		a.invocation = ncli.Configure(cmd)
		cmd.SetArgs(args)
		cmd.SetOut(&out)
		cmd.SetErr(&diag)
		if err := cmd.ExecuteContext(ctx); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return diag.String() + out.String()
	}
	if _, err := r.App.Build(ctx, online.source, nil, device.Selector{}, ledger.Manifest{}); err != nil {
		t.Fatal(err)
	}
	r.App.Collector, r.App.Refresher = online, online
	if got := run("device", "192.0.2.1", "--collect", "--verbose"); !strings.Contains(diag.String(), "采集设备回显 1/1  成功 1") || strings.Contains(out.String(), "采集设备回显") || !strings.Contains(got, "已刷新 1 台") || !strings.Contains(got, "刷新设备 sw\n") {
		t.Fatalf("refresh: %s", got)
	}
	published, err := r.App.Ledgers.Latest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := run("device", "192.0.2.1", "--collect", "--max-age", "1h"); !strings.Contains(got, "未刷新（1 台）") || strings.Contains(got, "采集设备回显") {
		t.Fatalf("fresh reuse: %s", got)
	}
	if latest, err := r.App.Ledgers.Latest(ctx); err != nil || latest != published {
		t.Fatalf("fresh reuse published another batch: %v", err)
	}
	if got := run("collect", "192.0.2.1", "--max-age", "1h", "--quiet"); !strings.Contains(got, "批次") || strings.Contains(got, "未刷新") {
		t.Fatalf("a CPU-only batch must still run full collection: %s", got)
	}

	if got := run("watch", "--once", "site=hq"); !strings.Contains(got, "高危发现 0") || strings.Contains(got, "采集设备回显") {
		t.Fatalf("watch: %s", got)
	}
	v, err := r.App.Open(ctx, "", false)
	if err != nil {
		t.Fatal(err)
	}
	other := v.Ledger.Device("192.0.2.2")
	if other == nil || !other.Observed.Equal(at) || other.System.CPU[0].Min5.V != 95 || len(v.Manifest.Refreshed.Hosts) != 1 {
		t.Fatal("scoped watch lost the unselected high-CPU device")
	}
	if got := run("collect", "192.0.2.1"); !strings.Contains(diag.String(), "采集设备回显 1/1  成功 1") || strings.Contains(out.String(), "采集设备回显") {
		t.Fatalf("collection progress: %s", got)
	}
	for _, flags := range [][]string{{"--quiet"}, {"--json"}, {"--format", "json"}} {
		run(append([]string{"device", "192.0.2.1", "--collect"}, flags...)...)
		if diag.Len() != 0 || (flags[0] != "--quiet" && !json.Valid(out.Bytes())) {
			t.Fatalf("refresh %v: stdout %q, stderr %q", flags, out.String(), diag.String())
		}
	}
}

func refreshInputs(t *testing.T, at time.Time) oneHostRound {
	t.Helper()
	dir := t.TempDir()
	src, err := bootstrap.Source(dir)
	if err != nil {
		t.Fatal(err)
	}
	var fresh capture.Capture
	for _, host := range []string{"192.0.2.1", "192.0.2.2"} {
		c := capture.Capture{Host: netip.MustParseAddr(host), Prompt: "<sw>", Outputs: []capture.Output{
			{Command: "display interface brief", Raw: "Brief information on interfaces in bridge mode:\n", RecordedAt: at},
			{Command: "display cpu-usage", Raw: "Slot 1 CPU 0 CPU usage:\n      95% in last 5 minutes\n", RecordedAt: at},
		}}
		if err := nsnap.WriteDir(t.Context(), filepath.Join(dir, host), c); err != nil {
			t.Fatal(err)
		}
		if !fresh.Host.IsValid() {
			fresh = c
			fresh.Outputs[1].Raw = strings.ReplaceAll(c.Outputs[1].Raw, "95%", "5%")
			for i := range fresh.Outputs {
				fresh.Outputs[i].RecordedAt = time.Now().UTC()
			}
		}
	}
	return oneHostRound{source: src, input: fresh}
}

func (o oneHostRound) Targets(sel device.Selector, _ *ledger.Ledger) ([]device.Device, error) {
	id := device.Device{Mgmt: o.input.Host, Platform: "h3c"}
	if sel.Match(id) {
		return []device.Device{id}, nil
	}
	return nil, nil
}

type shortProgressOutput struct{ writes int }

func (w *shortProgressOutput) Write(p []byte) (int, error) {
	w.writes++
	if w.writes == 1 {
		return len(p), nil
	}
	return len(p) - 1, nil
}

func TestProgressFinalWritePreservesPublishedBatch(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{{"collect", "--all"}, {"device", "192.0.2.1", "--collect"}} {
		t.Run(args[0], func(t *testing.T) {
			t.Parallel()
			diag := &shortProgressOutput{}
			a := &app{env: Env{Home: t.TempDir(), Now: time.Now, Stdout: io.Discard, Stderr: diag}}
			r, err := a.load(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			round := refreshInputs(t, time.Now().Add(-time.Hour))
			r.App.Collector, r.App.Refresher = round, round
			cmd := a.root()
			a.invocation = ncli.Configure(cmd)
			cmd.SetArgs(args)
			cmd.SetOut(io.Discard)
			cmd.SetErr(diag)
			err = cmd.ExecuteContext(t.Context())
			committed, ok := errors.AsType[*workflow.BatchCommittedError](err)
			batch, readErr := r.App.Ledgers.Latest(t.Context())
			if !errors.Is(err, io.ErrShortWrite) || !ok || readErr != nil || committed.Batch != batch {
				t.Fatalf("progress writes %d, result %v, latest %q: %v", diag.writes, err, batch, readErr)
			}
		})
	}
}

func TestWatchReportsPublishedPartialBatch(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	a := &app{env: Env{Home: t.TempDir(), Now: time.Now, Stdout: &out, Stderr: &out}}
	r, err := a.load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	online := refreshInputs(t, time.Now().Add(-time.Hour))
	online.failed = []string{"192.0.2.2"}
	r.App.Collector, r.App.Refresher = online, online
	cmd := a.root()
	a.invocation = ncli.Configure(cmd)
	cmd.SetArgs([]string{"watch", "--all", "--once", "--json"})
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	err = cmd.ExecuteContext(t.Context())
	if err == nil {
		t.Fatalf("partial exit: %v", err)
	}
	var doc struct {
		Result struct{ Status, Summary, Reason string }
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	v, err := r.App.Open(t.Context(), "", false)
	if err != nil {
		t.Fatal(err)
	}
	rec := doc.Result
	for _, part := range []string{v.Manifest.Batch, "采集 1/2 台", "失败 1 台"} {
		if rec.Status != "failed" || !strings.Contains(rec.Summary, part) || !strings.Contains(rec.Reason, "采集失败") {
			t.Fatalf("published batch missing from partial watch: %+v", rec)
		}
	}
}

func TestCollectionRedactsPostPublicationFailure(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{{"collect", "--all"}, {"watch", "--all", "--once"}, {"watch", "--all", "--rounds=1"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			t.Parallel()
			archiveErr := errors.New("private-archive-detail")
			a := &app{env: Env{Home: t.TempDir(), Now: time.Now, Stdout: io.Discard, Stderr: io.Discard}}
			r, err := a.load(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			r.App.Collector = refreshInputs(t, time.Now().Add(-time.Hour))
			r.App.ArchivePublished = func(context.Context, *workflow.View, []locate.Sighting) error { return archiveErr }
			cmd := a.root()
			a.invocation = ncli.Configure(cmd)
			cmd.SetArgs(args)
			cmd.SetOut(io.Discard)
			cmd.SetErr(io.Discard)
			err = cmd.ExecuteContext(t.Context())
			committed, ok := errors.AsType[*workflow.BatchCommittedError](err)
			if !ok || !errors.Is(err, archiveErr) || strings.Contains(errText(err), archiveErr.Error()) || !strings.Contains(errText(err), committed.Batch) {
				t.Fatalf("lost batch or exposed private detail: %v", err)
			}
		})
	}
}

func TestCollectTextDistinguishesPartialEvidence(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	a := &app{env: Env{Home: t.TempDir(), Now: time.Now, Stdout: &out, Stderr: io.Discard}}
	r, err := a.load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	round := refreshInputs(t, time.Now().Add(-time.Hour))
	round.partial = []string{"192.0.2.1"}
	r.App.Collector = round
	cmd := a.root()
	a.invocation = ncli.Configure(cmd)
	cmd.SetArgs([]string{"collect", "--all"})
	cmd.SetOut(&out)
	cmd.SetErr(io.Discard)
	err = cmd.ExecuteContext(t.Context())
	if err == nil || strings.Contains(out.String(), "成功 1 台") || !strings.Contains(out.String(), "证据不完整 1 台") {
		t.Fatalf("partial collection looked successful: %v, %s", err, &out)
	}
}

func TestCollectionScopeMatchesPreview(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	ctx := t.Context()
	config := filepath.Join(l.home, ".gatework")
	if err := os.MkdirAll(config, 0700); err != nil {
		t.Fatal(err)
	}
	const devices = `devices:
  - {id: one, name: new-a, site: east, mgmt: 192.0.2.1, platform: nxos}
  - {id: two, name: new-b, site: east, mgmt: 192.0.2.2, platform: nxos}
  - {id: changed, name: new-c, site: east, mgmt: 192.0.2.3, platform: nxos}
`
	for file, body := range map[string]string{"devices.yml": devices, "swtele.yml": "inventory: devices.yml\n"} {
		if err := os.WriteFile(filepath.Join(config, file), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	old := make([]*swtele.Device, 0, 3)
	for idx, id := range []string{"one", "two", "three"} {
		addr := netip.AddrFrom4([4]byte{192, 0, 2, byte(idx + 1)})
		d := swtele.New(device.Device{ID: id, Name: "old-" + id, Site: "west", Mgmt: addr, Platform: "nxos"}, at)
		d.System.Hostname = "seen-" + id
		d.Config = &swtele.DeviceConfig{Hostname: "config-" + id}
		old = append(old, d)
	}
	l.save(t, old...)
	a := &app{env: Env{Home: l.home, Now: time.Now}}
	r, err := a.load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	parent, err := r.App.CollectionBase(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		args []string
		want []string
	}{
		{
			name: "exclude observed alias",
			args: []string{"--select", "site=east", "--exclude", "hostname=seen-one"},
			want: []string{"two", "changed"},
		},
		{
			name: "exclude backup alias",
			args: []string{"site=east", "--select", "platform=nxos", "--exclude", "hostname=config-two"},
			want: []string{"one", "changed"},
		},
		{
			name: "old alias and current site",
			args: []string{"hostname=seen-one", "--select", "site=east"},
			want: []string{"one"},
		},
		{name: "address reused", args: []string{"site=east", "--select", "hostname=seen-three"}},
		{name: "nothing left", args: []string{"hostname=new-b", "--exclude", "hostname=seen-two"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cmd, _, err := OperatorCommands().Find([]string{"collect", "--all"})
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.ParseFlags(tc.args); err != nil {
				t.Fatal(err)
			}
			parsed, err := selectDevices(cmd, cmd.Flags().Args())
			if err != nil {
				t.Fatal(err)
			}
			sel, err := r.CollectionSelector(t.Context(), parsed.positional, parsed.flags)
			if len(tc.want) == 0 {
				if err == nil {
					t.Fatal("empty intersection must not expand to the entire inventory")
				}
				if plan, err := r.PlanCollection(t.Context(), parsed.positional, parsed.flags); err != nil || plan.Devices == nil || len(plan.Devices) != 0 {
					t.Fatalf("empty preview: %+v, %v", plan, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			targets, err := r.App.Refresher.Targets(sel, parent.Ledger)
			if err != nil {
				t.Fatal(err)
			}
			var plan bootstrap.CollectionPlan
			args := append([]string{"collect", "--dry-run"}, tc.args...)
			l.run(t, ExitOK, &plan, args...)
			actual, preview := []string{}, []string{}
			for _, d := range targets {
				actual = append(actual, d.ID)
			}
			for _, d := range plan.Devices {
				preview = append(preview, d.Device.ID)
			}
			if !slices.Equal(actual, tc.want) || !slices.Equal(preview, tc.want) {
				t.Fatalf("actual %v preview %v, want %v", actual, preview, tc.want)
			}
		})
	}
}

func TestCollectionLimitsUseResolvedParallel(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		flags []string
		want  int
	}{
		{"settings", nil, 50},
		{"explicit flag", []string{"--parallel", "7"}, 7},
		{"dimensions", []string{"--dimension", "cpu"}, 50},
		{"preview", []string{"--dry-run"}, 0},
		{"invalid", []string{"--parallel", "-1"}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			home := t.TempDir()
			dir := filepath.Join(home, ".gatework")
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			for name, body := range map[string]string{"swtele.yml": "inventory: devices.yml\nparallel: 50\n", "devices.yml": "devices:\n  - {id: switch, name: switch, mgmt: 192.0.2.1, platform: h3c}\n"} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
					t.Fatal(err)
				}
			}
			var got []int
			var stderr bytes.Buffer
			env := Env{Home: home, Stdout: io.Discard, Stderr: &stderr, CollectionLimits: func(_ context.Context, n int) (context.Context, error) {
				got = append(got, n)
				return nil, errors.New("stop at admission before any device opens")
			}}
			args := append([]string{"collect", "--all", "--native-only"}, tc.flags...)
			code := Run(t.Context(), args, env)
			if (tc.want == 0 && len(got) != 0) || (tc.want != 0 && (!slices.Equal(got, []int{tc.want}) || code == 0)) {
				t.Fatalf("limits = %v, want %d (zero skips), exit %d, stderr %s", got, tc.want, code, stderr.String())
			}
		})
	}
}

func TestCollectionProgressExplainsWorkerCount(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		quiet, json, want bool
	}{
		{false, false, true},
		{true, false, false},
		{false, true, false},
	} {
		var diag bytes.Buffer
		a := &app{env: Env{CollectionLimits: func(ctx context.Context, _ int) (context.Context, error) { return ctx, nil }}}
		cmd := a.root()
		cmd.SetContext(t.Context())
		cmd.SetErr(&diag)
		a.quiet, a.json = tc.quiet, tc.json
		if err := a.foregroundLimits(cmd, 50); err != nil {
			t.Fatal(err)
		}
		if tc.want && (!strings.Contains(diag.String(), "并发上限 50 台") || !strings.Contains(diag.String(), "写缓存")) || !tc.want && diag.Len() != 0 {
			t.Fatalf("quiet=%t json=%t progress %q", tc.quiet, tc.json, diag.String())
		}
	}
}

func TestCollectionScopeReuse(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		kind    string
		age     time.Duration
		wantErr bool
	}{
		{"runtime", 119 * time.Minute, true},
		{"running-config", 47 * time.Hour, true},
		{"both", 119 * time.Minute, false},
		{"runtime", 0, false},
		{"running-config", 0, false},
	} {
		cmd := (&app{}).collectCmd()
		if err := cmd.ParseFlags([]string{"--kind", tc.kind, "--native-only"}); err != nil {
			t.Fatal(err)
		}
		kind, dims, err := collectionScope(cmd, "", tc.age)
		if tc.wantErr {
			if !errors.Is(err, ncli.ErrUsage) {
				t.Errorf("%s, age %s: expected usage error, got %v", tc.kind, tc.age, err)
			}
		} else if err != nil || kind != tc.kind || len(dims) != 0 {
			t.Errorf("%s, age %s: scope %q dimensions %v err %v", tc.kind, tc.age, kind, dims, err)
		}
	}
}

func TestCollectionLegacyConfigDirectory(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	a := &app{env: Env{Home: t.TempDir(), Now: time.Now, Stdout: io.Discard, Stderr: io.Discard}}
	r, err := a.load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	online := refreshInputs(t, time.Now().UTC())
	r.App.Collector = online
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, online.input.Host.String()+".cfg"), []byte("sysname leaf\nreturn"), 0600); err != nil {
		t.Fatal(err)
	}
	r.ConfigsDir = filepath.Join(dir, "missing")
	cr, ir, err := a.collectOnce(ctx, r, device.Selector{}, dir, workflow.CollectionEvents{}, nil)
	if err != nil || ir.Configured != 1 {
		t.Fatalf("legacy collector overlay: configured=%d err=%v", ir.Configured, err)
	}
	d := cr.View.Ledger.ByMgmt(online.input.Host)
	if d.Config == nil || d.Config.Source != ledger.ConfigSourceExternal || !d.CollectedAt(swtele.DimConfig).IsZero() {
		t.Fatal("legacy configuration lost its origin")
	}
}
