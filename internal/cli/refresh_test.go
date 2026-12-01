package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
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
	"github.com/gatework/swtele/adapter/store"
	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/internal/workflow"
)

// refreshInputs stores a two-device parent and prepares a new reply for the first device.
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

type interruptedRefresh struct {
	oneHostRound
	cancel context.CancelFunc
}

func (r interruptedRefresh) Refresh(ctx context.Context, hosts []netip.Addr, _ []evidence.Dimension, e workflow.CollectionEvents) (workflow.CollectResult, error) {
	e.Targets(len(hosts))
	e.Started(hosts[0])
	r.cancel()
	e.Finished(hosts[0], false)
	return workflow.CollectResult{}, ctx.Err()
}

func TestHealthRefreshOutput(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name                    string
		args                    []string
		progress, verbose       bool
		jsonOutput, interrupted bool
	}{
		{name: "one device", args: []string{"health", "192.0.2.1", "--collect"}, progress: true},
		{name: "explicit selector", args: []string{"health", "--select", "192.0.2.1", "--collect"}, progress: true},
		{name: "verbose success", args: []string{"health", "192.0.2.1", "--collect", "--verbose"}, progress: true, verbose: true},
		{name: "quiet text", args: []string{"health", "192.0.2.1", "--collect", "--quiet"}},
		{name: "quiet before health", args: []string{"--quiet", "health", "192.0.2.1", "--collect"}},
		{name: "JSON", args: []string{"health", "192.0.2.1", "--collect", "--json"}, jsonOutput: true},
		{name: "format JSON", args: []string{"health", "192.0.2.1", "--collect", "--format", "json"}, jsonOutput: true},
		{name: "cancel with pending device", args: []string{"health", "192.0.2.0/24", "--collect"}, interrupted: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var out, diag bytes.Buffer
			a := &app{env: Env{Home: t.TempDir(), Now: time.Now, Stdout: &out, Stderr: &diag}}
			r, err := a.load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			online := refreshInputs(t, time.Now().Add(-24*time.Hour))
			if _, err := r.App.Import(ctx, online.source, nil, device.Selector{}); err != nil {
				t.Fatal(err)
			}
			r.App.Refresher = online
			if tc.interrupted {
				r.App.Refresher = interruptedRefresh{online, cancel}
			}
			cmd := a.root()
			a.invocation = ncli.Configure(cmd)
			cmd.SetArgs(tc.args)
			cmd.SetOut(&out)
			cmd.SetErr(&diag)
			err = cmd.ExecuteContext(ctx)
			if tc.interrupted {
				if !errors.Is(err, context.Canceled) || out.Len() != 0 ||
					!strings.Contains(diag.String(), "采集设备回显已取消：已成功 0 台，未成功完成 2 台（执行中 1，未开始 1，此前失败 0）") {
					t.Fatalf("interruption: %v, stdout %q, stderr %q", err, out.String(), diag.String())
				}
				return
			}
			if err != nil || out.Len() == 0 || strings.Contains(out.String(), "采集设备回显") {
				t.Fatalf("query: %v, stdout %q, stderr %q", err, out.String(), diag.String())
			}
			if !tc.progress && diag.Len() != 0 {
				t.Errorf("unexpected diagnostics %q", diag.String())
			}
			if tc.progress && (!strings.Contains(diag.String(), "采集设备回显 0/1") ||
				!strings.Contains(diag.String(), "采集设备回显 1/1  成功 1") || !strings.Contains(diag.String(), "已采集 1 台，生成批次")) {
				t.Errorf("missing progress or batch: %s", diag.String())
			}
			if strings.Contains(diag.String(), "已更新设备：sw") != tc.verbose {
				t.Errorf("verbose = %t, got %q", tc.verbose, diag.String())
			}
			if tc.jsonOutput {
				var doc struct {
					Schema string
					Result []json.RawMessage
				}
				if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc.Schema != "swtele.health.v1" || doc.Result == nil {
					t.Fatalf("health JSON: %v, %s", err, out.String())
				}
			} else if !strings.Contains(out.String(), "共 0 条发现") {
				t.Errorf("health result: %s", out.String())
			}
		})
	}
}

func TestHealthUsesExplicitAgeWithoutDial(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	s, err := store.Open(filepath.Join(home, ".local", "share", "gatework", "swtele", "latest"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	d := swtele.New(device.Device{Platform: "h3c", Mgmt: netip.MustParseAddr("192.0.2.1")}, now)
	for _, dim := range dimsHealth {
		d.Observe(dim, evidence.StatusComplete)
		d.Collect(dim, now)
	}
	if _, err := s.Save(t.Context(), now, "", []*swtele.Device{d}, nil); err != nil {
		t.Fatal(err)
	}
	settings := filepath.Join(home, "settings.yml")
	if err := os.WriteFile(settings, []byte("inventory: inventory.yml\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "inventory.yml"), []byte("devices: [{mgmt: 192.0.2.1, platform: h3c}]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var out, diag bytes.Buffer
	code := Run(t.Context(), []string{"health", "--settings", settings, "--select", d.Identity.Mgmt.String(), "--collect", "--max-age", "1h"}, Env{
		Home: home, Stdout: &out, Stderr: &diag, Now: func() time.Time { return now },
	})
	if code != ExitOK || !strings.Contains(diag.String(), "复用有效期内的观测 1 台") || !strings.Contains(out.String(), "条发现") {
		t.Fatalf("exit=%d stdout=%q stderr=%q", code, out.String(), diag.String())
	}
}

func TestRefreshNoteExplainsMissingEvidence(t *testing.T) {
	t.Parallel()
	res := workflow.RefreshResult{Batch: "batch", Refreshed: []string{"ok1", "ok2"}, Fresh: []string{"recent"}, Failed: []string{"192.0.2.2"}}
	for _, quiet := range []bool{false, true} {
		var b bytes.Buffer
		refreshNote(&b, res, quiet, false)
		if strings.Contains(b.String(), "ok1") || !strings.Contains(b.String(), "1 台采集失败，缺少本次证据：192.0.2.2") ||
			strings.Contains(b.String(), "已采集 2 台，生成批次 batch，1 台数据仍在有效期内") == quiet {
			t.Errorf("quiet=%t diagnostic=%q", quiet, b.String())
		}
	}
}
