package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/capture"
	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	nsnap "github.com/gatework/netops/store/snapshot"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
)

// oneHostRound supplies only the selected device's new answers.
type oneHostRound struct {
	failed []string
	source workflow.Source
	input  capture.Capture
}

func (o oneHostRound) Source() workflow.Source { return o.source }
func (o oneHostRound) Collect(_ context.Context, _ device.Selector, _ *ledger.Ledger, events workflow.CollectionEvents) (workflow.CollectResult, error) {
	if events.Targets != nil {
		events.Targets(1)
		events.Started(o.input.Host)
		events.Finished(o.input.Host, true)
	}
	return workflow.CollectResult{Devices: 1 + len(o.failed), Failed: o.failed, Collected: 1, Captures: []capture.Capture{o.input}}, nil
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
	if got := run("collect", "192.0.2.1", "--max-age", "1h", "--quiet"); !strings.Contains(got, r.Data) || strings.Contains(got, "未刷新") {
		t.Fatalf("fresh collection should return its existing root: %s", got)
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
	cmd.SetArgs([]string{"watch", "--once", "--json"})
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
