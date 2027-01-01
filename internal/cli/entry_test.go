package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
)

func TestShortcutUsesNativePreflight(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		args []string
		want string
	}{
		{nil, "duty"},
		{[]string{"--json", "--environment", "lab"}, "duty"},
		{[]string{"--environment", "collect", "192.0.2.31", "--json"}, "diagnose"},
		{[]string{"02:00:00:00:00:02"}, "diagnose"},
		{[]string{"edge"}, "diagnose"},
		{[]string{"--format", "json", "edge", "GE1/0/1"}, "port"},
		{[]string{"edge", "Po1", "--detail"}, "port"},
	} {
		before := slices.Clone(tc.args)
		entry := Prepare(tc.args)
		opts := ncli.ProcessOptions(OperatorCommands, entry.Args)
		if !slices.Equal(tc.args, before) || opts.Command != tc.want || opts.Acquisition {
			t.Errorf("shortcut %q became %q (%+v)", before, entry.Args, opts)
		}
	}
	for _, args := range [][]string{
		{"--help"}, {"-h"}, {"help", "diagnose"}, {"--version"}, {"commands", "--json"},
		{"completion", "bash"}, {"__complete", "edge"}, {"--", "edge"}, {"--unknown", "edge"},
		{"诊断", "edge"}, {"diag", "edge"}, {"port", "edge"}, {"maintenance", "edge", "Po1"},
		{"--environment", "diag", "collect", "--all"}, {"edge", "--collect"}, {"edge", "GE1/0/1", "--live=true"},
		{"edge", "GE1/0/1", "site=west"}, {"--settings", "edge", "--help"},
	} {
		if e := Prepare(args); !slices.Equal(e.Args, args) || e.summary {
			t.Errorf("unexpected fallback %q -> %q", args, e.Args)
		}
	}
}

func TestShortcutReadAndStatus(t *testing.T) {
	t.Parallel()
	l, batch := diagnosticLedger(t)
	for _, args := range [][]string{
		{"192.0.2.10"}, {"02:00:00:00:00:02"}, {"edge"}, {"diag", "edge", "GE1/0/1"}, {"诊断", "edge", "--port", "GE1/0/1"},
	} {
		argv := slices.Concat(args, []string{"--batch", batch})
		raw := diagnosticCLI(t, l.home, ExitError, append(argv, "--json")...)
		var doc struct {
			Operation, Status string
			Result            diagnosticResult
		}
		if err := json.Unmarshal([]byte(raw), &doc); err != nil || doc.Operation != "swtele.diagnose" || doc.Status != "partial" || doc.Result.Batch != batch {
			t.Fatalf("%v: %v %s", args, err, raw)
		}
		var out, diag bytes.Buffer
		code := Run(t.Context(), argv, Env{Stdout: &out, Stderr: &diag, Home: l.home})
		if code != ExitError || !strings.Contains(out.String(), batch) || diag.Len() != 0 {
			t.Errorf("%v: code=%d text=%q stderr=%q", args, code, &out, &diag)
		}
	}
	short := diagnosticCLI(t, l.home, ExitOK, "edge", "GE1/0/1")
	if regular := diagnosticCLI(t, l.home, ExitOK, "port", "edge", "GE1/0/1"); short != regular {
		t.Fatalf("different port summary: %s / %s", short, regular)
	}
	for _, args := range [][]string{
		{"unknown-device"}, {"diag", "edge", "GE1/0/1", "--port", "GE1/0/2"}, {"diag", "edge", "GE1/0/*"},
		{"diag", "edge*", "GE1/0/1"}, {"diag", "edge", "GE1/0/1", "extra"}, {"edge", "GE1/0/1", "site=west"},
		{"edge", "--collect"}, {"edge", "GE1/0/1", "--live"},
	} {
		diagnosticCLI(t, l.home, ExitUsage, args...)
	}
	if latest, err := l.store.Latest(t.Context()); err != nil || latest != batch {
		t.Fatalf("read changed publication: %q %v", latest, err)
	}
}

func TestLandingDutyAndHelp(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	at := time.Date(2026, 2, 1, 1, 0, 0, 0, time.UTC)
	l.save(t, triageSwitch(at, "192.0.2.1", "core", swtele.StateUp))
	at = at.Add(time.Minute)
	batch := l.save(t, triageSwitch(at, "192.0.2.1", "core", swtele.StateDown))
	var out, diag bytes.Buffer
	env := Env{Suite: true, Home: l.home, Stdout: &out, Stderr: &diag, Now: func() time.Time { return at.Add(5 * time.Minute) }}
	if code := Run(t.Context(), nil, env); code != ExitOK {
		t.Fatalf("exit %d: %s / %s", code, &out, &diag)
	}
	for _, part := range []string{"网络值班摘要", "优先查看 P1", "5 分钟前", "下一步 netops swtele diag 192.0.2.1", "--batch " + batch} {
		if !strings.Contains(out.String(), part) || strings.Count(out.String(), "下一步") != 1 {
			t.Fatalf("missing %q: %s", part, &out)
		}
	}
	body := diagnosticCLI(t, l.home, ExitOK, "--json")
	if !strings.Contains(body, `"operation":"swtele.duty"`) || !strings.Contains(body, batch) {
		t.Fatal(body)
	}
	out.Reset()
	if code := Run(t.Context(), []string{"--help"}, env); code != 0 || !strings.Contains(out.String(), "netops swtele edge01 GE1/0/1") || strings.Contains(out.String(), batch) {
		t.Fatalf("explicit help lost: %d %s", code, &out)
	}
}

func TestLandingWithoutEvidence(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	var out, diag bytes.Buffer
	env := Env{Home: home, Stdout: &out, Stderr: &diag}
	check := func(want string, args ...string) {
		t.Helper()
		out.Reset()
		diag.Reset()
		if got := Run(t.Context(), args, env); got != 1 || out.Len() != 0 || !strings.Contains(diag.String(), want) || strings.Count(diag.String(), "下一步") != 1 {
			t.Fatalf("%v got %d: %s %s", args, got, &out, &diag)
		}
	}
	check("swtele inventory list")
	if items, err := os.ReadDir(home); err != nil || len(items) != 0 {
		t.Fatalf("cold start created files: %v %v", items, err)
	}
	check("swtele ledger list", "--batch", "missing")
	check("swtele snapshot list", "--offline")
	settings := filepath.Join(home, "settings.yml")
	if err := os.WriteFile(settings, []byte("inventory: inventory.yml\n"), 0600); err != nil {
		t.Fatal(err)
	}
	check("swtele settings show", "--settings", settings)
	if err := os.WriteFile(filepath.Join(home, "inventory.yml"), []byte("devices:\n  - {id: edge, mgmt: 192.0.2.1, platform: nxos}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	check("swtele collect --all --dry-run", "--settings", settings)
}

func TestLandingKeepsCoverageWarningBeforeNextStep(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	at := time.Date(2026, 2, 1, 1, 0, 0, 0, time.UTC)
	d := triageSwitch(at, "192.0.2.1", "core", swtele.StateUp)
	d.Observe(swtele.DimNeighbors, evidence.StatusPartial)
	batch := l.save(t, d, triageSwitch(at, "192.0.2.2", "edge", swtele.StateUp))
	var out, diag bytes.Buffer
	env := Env{Home: l.home, Stdout: &out, Stderr: &diag, Now: func() time.Time { return at.Add(time.Minute) }}
	if code := Run(t.Context(), nil, env); code != ExitError || diag.Len() != 0 {
		t.Fatalf("exit %d: %s / %s", code, &out, &diag)
	}
	before, after, ok := strings.Cut(out.String(), "下一步 ")
	if !ok || !strings.Contains(before, "证据不完整 1/2 台") || !strings.Contains(after, "--batch "+batch) || strings.Count(after, "\n") != 1 {
		t.Fatal(out.String())
	}
}
