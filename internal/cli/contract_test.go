package cli

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	nsnap "github.com/gatework/netops/v2/store/snapshot"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/store"
	"github.com/gatework/swtele/delta"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
)

// queryFleet records the actual requested hosts independently of the selector presented by Cobra.
type queryFleet struct {
	oneHostRound
	ids    []device.Device
	dialed []netip.Addr
	failed netip.Addr
}

func (f *queryFleet) Targets(s device.Selector, _ *ledger.Ledger) ([]device.Device, error) {
	var ids []device.Device
	for _, d := range f.ids {
		if s.Match(d) {
			ids = append(ids, d)
		}
	}
	return ids, nil
}

func (f *queryFleet) Refresh(_ context.Context, hosts []netip.Addr, _ []evidence.Dimension, _ workflow.CollectionEvents) (workflow.CollectResult, error) {
	r := workflow.CollectResult{Devices: len(hosts)}
	f.dialed = append(f.dialed, hosts...)
	for _, h := range hosts {
		if h == f.failed {
			r.Failed = append(r.Failed, h.String())
			continue
		}
		c := f.input
		c.Host = h
		r.Captures = append(r.Captures, c)
		r.Collected++
	}
	return r, nil
}

func TestFindingCommandsSeparateExcludedDevicesAndRules(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"risk", "health", "flap"} {
		root := (&app{}).root()
		ncli.Configure(root)
		cmd, _, err := root.Find([]string{name})
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.ParseFlags([]string{"--exclude", "site=hq,role=lab", "--exclude-rule", "link.,flap."}); err != nil {
			t.Fatal(err)
		}
		sel, err := ncli.DeviceSelector(cmd)
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			site, role string
			keep       bool
		}{{"hq", "lab", false}, {"hq", "core", true}, {"branch", "lab", true}} {
			if sel.Match(device.Device{Site: tc.site, Role: tc.role}) != tc.keep {
				t.Fatalf("%s selected the wrong devices for %s/%s", name, tc.site, tc.role)
			}
		}
		prefixes, err := cmd.Flags().GetStringSlice("exclude-rule")
		if err != nil || !slices.Equal(prefixes, []string{"link.", "flap."}) {
			t.Fatalf("%s rule prefixes %v: %v", name, prefixes, err)
		}
	}
}

func TestQueryAcquiresManagementAddressEvenWhenOldInterfaceOwnsIt(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	var out, diag bytes.Buffer
	a := &app{env: Env{Home: t.TempDir(), Now: time.Now, Stdout: &out, Stderr: &diag}}
	r, err := a.load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	owned := netip.MustParsePrefix("192.0.2.2/24")
	old := swtele.New(device.Device{Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "h3c"}, time.Now())
	old.Interfaces.Ensure("Vlan-interface1").Addresses = []swtele.IfAddr{{Prefix: owned}}
	seed := ledger.New("seed", old.Observed, []*swtele.Device{old})
	if seed.AddressOwner(owned.Addr()) != old || seed.ByMgmt(owned.Addr()) != nil {
		t.Fatal("interface ownership and dial identity were conflated")
	}
	st, err := store.OpenContext(ctx, r.Data)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Save(ctx, old.Observed, "seed", []*swtele.Device{old}, nil); err != nil {
		t.Fatal(err)
	}
	target := device.Device{Mgmt: owned.Addr(), Platform: "h3c"}
	f := &queryFleet{oneHostRound: refreshInputs(t, time.Now()), ids: []device.Device{target}}
	r.App.Refresher = f
	cmd := a.root()
	a.invocation = ncli.Configure(cmd)
	cmd.SetArgs([]string{"health", "--collect", "--select", "ip=192.0.2.2", "--json"})
	cmd.SetOut(&out)
	cmd.SetErr(&diag)
	if err := cmd.ExecuteContext(ctx); err != nil {
		t.Fatalf("health: %v %s", err, &diag)
	}
	view, err := r.App.Open(ctx, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.dialed, []netip.Addr{target.Mgmt}) || view.Ledger.ByMgmt(target.Mgmt) == nil ||
		view.Ledger.ByMgmt(old.Identity.Mgmt) == nil || !slices.Equal(view.Manifest.Refreshed.Hosts, []string{target.Mgmt.String()}) {
		t.Fatalf("dialed %v, published hosts %v", f.dialed, view.Manifest.Refreshed)
	}
}

func TestLedgerDiffReportsOutOfScopeAndFailedDevices(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	at := time.Unix(1800000000, 0)
	a, b := cpuSwitch(at, "192.0.2.1", "a", 5), cpuSwitch(at, "192.0.2.2", "b", 5)
	p := a.Interfaces.Ensure("GE1/0/1")
	p.Kind, p.Oper = swtele.KindPhysical, swtele.StateUp
	a.Observe(swtele.DimInterfaces, evidence.StatusComplete)
	before := l.save(t, a, b)
	p.Oper = swtele.StateDown
	for _, reason := range []string{"out_of_scope", "observation_failed"} {
		m := ledger.Manifest{At: at.Add(time.Hour), Parent: before, Refreshed: &ledger.Refreshed{Dims: []evidence.Dimension{swtele.DimInterfaces}}}
		if reason == "observation_failed" {
			m.Failed = []string{b.Identity.Mgmt.String()}
		}
		expected, err := l.store.Latest(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		after, err := l.store.Publish(t.Context(), expected, m, []*swtele.Device{a}, nil)
		if err != nil {
			t.Fatal(err)
		}
		var result delta.Comparison
		l.run(t, ExitError, &result, "ledger", "diff", before, after.Batch, "--kind", "port_state")
		if result.From != before || result.To != after.Batch || len(result.Changes) != 1 || len(result.Gaps) != 1 || result.Gaps[0].Mgmt != b.Identity.Mgmt.String() || result.Gaps[0].Reason != reason {
			t.Fatalf("partial diff: %+v", result)
		}
		l.run(t, ExitOK, &result, "ledger", "diff", before, "--batch", after.Batch, "--select", "ip=192.0.2.1", "--kind", "port_state")
		if len(result.Changes) != 1 || len(result.Gaps) != 0 {
			t.Fatalf("A-only comparison: %+v", result)
		}
	}
}

func TestSettingsRejectInvalidCollectionLimits(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	settings := filepath.Join(home, "swtele.yml")
	for _, tc := range []struct{ body, field string }{
		{"parallel: -1", "parallel"},
		{"parallel: 501", "parallel"},
		{"inventory_sync_interval: -1s", "inventory_sync_interval"},
		{"ssh: {port: 65536}", "ssh.port"},
		{"ssh: {host_key_policy: private-invalid}", "ssh.host_key_policy"},
		{"history_retention: {daily_days: 3, sample_days: 4}", "history_retention"},
		{"timezone: 15", "timezone"},
		{"schedule: private-invalid", "schedule"},
		{"webhook: {url: private-invalid}", "webhook.url"},
		{"device_timeout: private-invalid", "device_timeout"},
		{"ssh: {login_timeout: -1s}", "ssh.login_timeout"},
		{"ssh: {command_timeout: 0s}", "ssh.command_timeout"},
	} {
		if err := os.WriteFile(settings, []byte(tc.body), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{{"settings", "validate"}, {"ledger", "list", "--offline"}} {
			var out, diag bytes.Buffer
			code := Run(t.Context(), append([]string{"--settings", settings}, args...), Env{Home: home, Stdout: &out, Stderr: &diag})
			if code != ExitUsage || !strings.Contains(diag.String(), tc.field) || strings.Contains(diag.String(), "private-invalid") {
				t.Errorf("%s %v: code=%d stderr=%s", tc.field, args, code, &diag)
			}
		}
	}
}

func TestCollectionSettingsUseEffectiveOverrides(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	settings := filepath.Join(home, "swtele.yml")
	if err := os.WriteFile(settings, []byte("parallel: -1\nssh: {login_timeout: invalid}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(home, ".gatework", "environments")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "lab.yml"), []byte("inventory: devices.yml\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "devices.yml"), []byte("devices: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		overrides []string
		want      int
		field     string
	}{
		{[]string{"--environment", "lab", "--parallel", "500"}, ExitOK, ""},
		{[]string{"--environment", "lab"}, ExitUsage, "parallel"},
		{[]string{"--parallel", "1"}, ExitUsage, "ssh.login_timeout"},
		{[]string{"--environment", "lab", "--parallel", "501"}, ExitUsage, "--parallel"},
	} {
		args := append([]string{"--settings", settings, "--offline", "ledger", "list"}, tc.overrides...)
		var out, diag bytes.Buffer
		code := Run(t.Context(), args, Env{Home: home, Stdout: &out, Stderr: &diag})
		if code != tc.want || !strings.Contains(diag.String(), tc.field) {
			t.Errorf("%v: code=%d stderr=%s", tc.overrides, code, &diag)
		}
	}
}

func TestDuplicateInventoryIsAUsageErrorBeforeCollection(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ reason, entry string }{
		{"duplicate_address", "{id: second, mgmt: '::ffff:192.0.2.1', platform: ios}"},
		{"duplicate_id", "{id: first, mgmt: 192.0.2.2, platform: ios}"},
	} {
		dir := t.TempDir()
		file := filepath.Join(dir, "inventory.yml")
		body := "devices:\n  - {id: first, mgmt: 192.0.2.1, platform: h3c}\n  - " + tc.entry + "\n"
		if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		settings := filepath.Join(dir, "swtele.yml")
		if err := os.WriteFile(settings, []byte("inventory: inventory.yml\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{{"collect", "--all"}} {
			var out, diag bytes.Buffer
			code := Run(t.Context(), append([]string{"--settings", settings}, args...), Env{Home: dir, Stdout: &out, Stderr: &diag})
			if code != ExitUsage || !strings.Contains(diag.String(), tc.reason) {
				t.Fatalf("%v: got %d %q, want %s", args, code, &diag, tc.reason)
			}
		}
	}
}

type pruneFailure struct{ workflow.Ledgers }

func (pruneFailure) Prune(context.Context, int) (int, error) {
	return 0, errors.New("retention unavailable")
}

func TestImportReportsBatchOnPostCommitError(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	a := &app{env: Env{Home: t.TempDir(), Now: time.Now, Stdout: &out, Stderr: &out}}
	r, err := a.load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	r.App.Ledgers = pruneFailure{r.App.Ledgers}
	cmd := a.root()
	a.invocation = ncli.Configure(cmd)
	cmd.SetOut(&out)
	src := refreshInputs(t, time.Now()).source
	cacheDir := t.TempDir()
	inv, _ := device.New([]device.Device{{ID: "a", Platform: "h3c", Mgmt: netip.MustParseAddr("192.0.2.1")}, {ID: "b", Platform: "h3c", Mgmt: netip.MustParseAddr("192.0.2.2")}})
	export := t.TempDir()
	for _, d := range inv.All() {
		c, err := nsnap.ReadDir(t.Context(), filepath.Join(src.Name(), d.Mgmt.String()))
		if err != nil {
			t.Fatal(err)
		}
		if err := nsnap.WriteExport(t.Context(), filepath.Join(export, d.Mgmt.String()), "lab", d, c); err != nil {
			t.Fatal(err)
		}
	}
	_, set, err := nsnap.ImportSet(t.Context(), cacheDir, "lab", inv, export, false)
	if err != nil {
		t.Fatal(err)
	}
	r.Environment = &nboot.Environment{Name: "lab", CacheDir: cacheDir}
	cmd.SetArgs([]string{"ledger", "build", "--snapshot", set.ID, "--json"})
	runErr := cmd.ExecuteContext(t.Context())
	batch, err := r.App.Ledgers.Latest(t.Context())
	if err != nil || batch == "" || runErr == nil || !strings.Contains(runErr.Error(), batch) || !strings.Contains(out.String(), batch) {
		t.Fatalf("latest %q, run error %v, read error %v, output %s", batch, runErr, err, &out)
	}
}

// Read-only ledger commands do not load online credentials. A damaged
// history database is operational failure; invalid online settings are usage.
func TestOfflineAndOnlineFailures(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	env := Env{Home: dir}
	data := (nboot.Env{Home: dir, App: "swtele"}).DataRoot()
	if err := os.MkdirAll(data, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(data, "default.sqlite"), []byte("damaged SQLite"), 0600); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(dir, "invalid.env")
	if err := os.WriteFile(bad, []byte("bad credentials"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		args []string
		code int
	}{
		{[]string{"--env-file", bad, "ledger", "list"}, ExitOK},
		{[]string{"--env-file", bad, "ledger", "list", "--archive"}, ExitError},
		{[]string{"--env-file", bad, "collect"}, ExitUsage},
		{[]string{"--settings", filepath.Join(dir, "missing.yml"), "ledger", "list"}, ExitUsage},
	} {
		var out, diag bytes.Buffer
		env.Stdout, env.Stderr = &out, &diag
		if got := Run(t.Context(), row.args, env); got != row.code {
			t.Fatalf("%q code %d, want %d: %s", row.args, got, row.code, &diag)
		}
	}
}
