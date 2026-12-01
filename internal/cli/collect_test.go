package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/capture"
	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
)

// oneHostRound supplies only the selected device's new answers.
type oneHostRound struct {
	source workflow.Source
	input  capture.Capture
}

func (o oneHostRound) Targets(sel device.Selector, _ *ledger.Ledger) ([]device.Device, error) {
	var found []device.Device
	for _, host := range []string{"192.0.2.1", "192.0.2.2"} {
		d := device.Device{Mgmt: netip.MustParseAddr(host), Site: "hq", Platform: "h3c"}
		if sel.Match(d) {
			found = append(found, d)
		}
	}
	return found, nil
}
func (o oneHostRound) Source() workflow.Source { return o.source }
func (o oneHostRound) Collect(_ context.Context, _ device.Selector, _ *ledger.Ledger, events workflow.CollectionEvents) (workflow.CollectResult, error) {
	if events.Targets != nil {
		events.Targets(1)
		events.Started(o.input.Host)
		events.Finished(o.input.Host, true)
	}
	return workflow.CollectResult{Devices: 1, Collected: 1, Captures: []capture.Capture{o.input}}, nil
}
func (o oneHostRound) Refresh(ctx context.Context, _ []netip.Addr, _ []evidence.Dimension, events workflow.CollectionEvents) (workflow.CollectResult, error) {
	return o.Collect(ctx, device.Selector{}, nil, events)
}
func (oneHostRound) Dimensions(string) []evidence.Dimension {
	return []evidence.Dimension{swtele.DimCPU}
}

func TestCLIRefreshAndScopedWatch(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	var out bytes.Buffer
	a := &app{env: Env{Home: t.TempDir(), Now: time.Now, Stdout: &out, Stderr: &out}}
	r, err := a.load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().Add(-24 * time.Hour).UTC()
	online := refreshInputs(t, at)
	run := func(args ...string) string {
		t.Helper()
		out.Reset()
		cmd := a.root() //nolint:contextcheck // Cobra passes the ExecuteContext context to each command.
		cmd.SetArgs(args)
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		if err := cmd.ExecuteContext(ctx); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return out.String()
	}
	run("ledger", "import", online.source.Name())
	r.App.Collector, r.App.Refresher = online, online
	if got := run("device", "192.0.2.1", "--collect"); !strings.Contains(got, "已采集 1 台") || !strings.Contains(got, "采集设备回显 1/1") {
		t.Fatalf("refresh: %s", got)
	}
	if got := run("watch", "--once", "site=hq"); !strings.Contains(got, "高危发现 0") {
		t.Fatalf("watch: %s", got)
	}
	v, err := r.App.Open(ctx, "", false)
	if err != nil {
		t.Fatal(err)
	}
	run("ledger", "rebuild")
	replayed, err := r.App.Open(ctx, "", false)
	if err != nil || replayed.Manifest.ReplayedFrom != v.Manifest.Batch || replayed.Ledger.Device("192.0.2.1").System.CPU[0].Min5.V != 5 {
		t.Fatalf("rebuild lost the online answer: %v", err)
	}
	other := replayed.Ledger.Device("192.0.2.2")
	if other == nil || !other.Observed.Equal(at) || other.System.CPU[0].Min5.V != 95 || len(v.Manifest.Refreshed.Hosts) != 1 {
		t.Fatal("scoped watch lost the unselected high-CPU device")
	}
	var diag bytes.Buffer
	for _, quiet := range []bool{false, true} {
		out.Reset()
		diag.Reset()
		cmd := a.root()
		a.invocation = ncli.Configure(cmd)
		args := []string{"collect", "site=hq"}
		if quiet {
			args = append(args, "--quiet", "--format", "json")
		}
		cmd.SetArgs(args)
		cmd.SetOut(&out)
		cmd.SetErr(&diag)
		if err := cmd.ExecuteContext(ctx); err != nil {
			t.Fatal(err)
		}
		if quiet {
			var doc struct {
				Result struct{ Path string } `json:"result"`
			}
			if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc.Result.Path != r.Data || diag.Len() != 0 {
				t.Fatalf("machine collect returned path %q, stderr %q, err %v", doc.Result.Path, diag.String(), err)
			}
		} else if strings.TrimSpace(out.String()) != r.Data || !strings.Contains(diag.String(), "采集设备回显 1/1") {
			t.Fatalf("collect stdout %q, stderr %q", out.String(), diag.String())
		}
	}
}
