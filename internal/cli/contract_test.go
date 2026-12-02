package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/store/snapshot"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/store"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
)

func TestCollectionVocabulary(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
		code int
	}{
		{[]string{"health", "--refresh"}, "--collect", 2},
		{[]string{"health", "--online"}, "--collect", 2},
		{[]string{"health", "--max-age", "5m"}, "--collect", 2},
		{[]string{"import", "/unused"}, "ledger import", 2},
		{[]string{"health", "--collect"}, "inventory", 2},
		{[]string{"collection", "status"}, "swtele collect", 1},
	} {
		var out, diag bytes.Buffer
		code := Run(t.Context(), append([]string{"--no-settings"}, tc.args...), Env{Home: t.TempDir(), Stdout: &out, Stderr: &diag})
		if code != tc.code || !strings.Contains(diag.String(), tc.want) {
			t.Errorf("%v: code %d, stdout %q, stderr %q", tc.args, code, &out, &diag)
		}
	}
}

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

func TestQueryContactsOnlyInventorySelectionAndRendersCurrentEvidence(t *testing.T) {
	h := t.TempDir()
	var out, diag bytes.Buffer
	a := &app{env: Env{Home: h, Now: time.Now, Stdout: &out, Stderr: &diag}}
	r, err := a.load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	f := &queryFleet{oneHostRound: refreshInputs(t, time.Now().Add(-24*time.Hour))}
	for i := range 55 {
		addr := netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)})
		f.ids = append(f.ids, device.Device{Mgmt: addr, Name: fmt.Sprintf("switch-%d", i+1), Platform: "h3c"})
	}
	r.App.Refresher = f
	run := func(args ...string) string {
		t.Helper()
		a.incomplete, a.thresholdHit = false, false
		out.Reset()
		diag.Reset()
		c := a.root()
		a.invocation = ncli.Configure(c)
		c.SetOut(&out)
		c.SetErr(&diag)
		c.SetArgs(append([]string{"--json", "--quiet"}, args...))
		if err := c.ExecuteContext(t.Context()); err != nil {
			t.Fatalf("%v: %v %s", args, err, &diag)
		}
		return out.String()
	}
	run("devices", "--collect")
	if len(f.dialed) != 55 {
		t.Fatalf("first collection scheduled %d inventory hosts", len(f.dialed))
	}
	f.dialed = nil
	run("devices", "--select", "192.0.2.1")
	if len(f.dialed) != 0 {
		t.Fatal("stored query opened a session")
	}
	f.failed = f.ids[1].Mgmt
	got := run("device", "--collect", "--select", "192.0.2.1", "--select", "192.0.2.2")
	if !slices.Equal(f.dialed, []netip.Addr{f.ids[0].Mgmt, f.failed}) ||
		!a.incomplete {
		t.Fatalf("dialed %v incomplete=%v", f.dialed, a.incomplete)
	}
	var result struct {
		Result    []swtele.Device
		Freshness struct{ Failed []string }
	}
	if err := json.Unmarshal([]byte(got), &result); err != nil || len(result.Result) != 1 ||
		result.Result[0].Identity.Mgmt != f.ids[0].Mgmt || !slices.Equal(result.Freshness.Failed, []string{f.failed.String()}) {
		t.Fatalf("current evidence: %v, %d rows, failures %v", err, len(result.Result), result.Freshness.Failed)
	}
}

func TestReadOnlySnapshotAndReportExport(t *testing.T) {
	home := t.TempDir()
	at := time.Now().Add(-time.Hour)
	source := refreshInputs(t, at).source.Name()
	filename := filepath.Join(t.TempDir(), "report.json")
	var out, diag bytes.Buffer
	env := Env{Home: home, Stdout: &out, Stderr: &diag}
	settings := filepath.Join(home, "swtele.yml")
	if err := os.WriteFile(settings, []byte("inventory: missing-inventory.yml\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".env"), []byte("bad \x00credentials"), 0o600); err != nil {
		t.Fatal(err)
	}
	code := Run(t.Context(), []string{"--config", settings, "report", "--snapshot", source, "--export", filename}, env)
	if code != ExitError || !strings.Contains(out.String(), "网络运行态台账报告") {
		t.Fatalf("snapshot report: %d %s %s", code, &out, &diag)
	}
	body, err := os.ReadFile(filename)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Schema    string
		Freshness struct {
			Source   string
			Receipts []cache.Receipt
		}
	}
	if err = json.Unmarshal(body, &doc); err != nil || doc.Schema != "swtele.report.v1" || doc.Freshness.Source != source || len(doc.Freshness.Receipts) != 2 {
		t.Fatalf("export: %v %+v", err, doc)
	}
	out.Reset()
	diag.Reset()
	if code = Run(t.Context(), []string{"--config", settings, "report", "--snapshot", source, "--format", "json"}, env); code != ExitError || !json.Valid(out.Bytes()) || !strings.Contains(out.String(), "swtele.report.v1") {
		t.Fatalf("snapshot JSON report: %d %s %s", code, &out, &diag)
	}
	if _, err := os.Stat(filepath.Join(home, ".local")); !os.IsNotExist(err) {
		t.Fatalf("snapshot opened the working ledger: %v", err)
	}
	out.Reset()
	diag.Reset()
	if code = Run(t.Context(), []string{"--config", settings, "collect"}, env); code != ExitUsage || !strings.Contains(diag.String(), ".env") {
		t.Fatalf("collect must diagnose the configured credentials: %d %s", code, &diag)
	}
	out.Reset()
	diag.Reset()
	if code = Run(t.Context(), []string{"--no-settings", "collection", "status"}, env); code != ExitError || !strings.Contains(diag.String(), "swtele collect") {
		t.Fatalf("snapshot published a ledger: %d %s", code, &out)
	}
}

func TestFindingsExitThresholdAndEvidencePrecedence(t *testing.T) {
	home := t.TempDir()
	s, err := store.Open(filepath.Join(home, ".local", "share", "gatework", "swtele", "latest"))
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC()
	d := swtele.New(device.Device{Mgmt: netip.MustParseAddr("192.0.2.1"), Site: "hq", Role: "core"}, at)
	d.Observe(swtele.DimCPU, evidence.StatusComplete)
	d.Collect(swtele.DimCPU, at)
	d.System.CPU = []swtele.CPULoad{{Min5: swtele.Some(95.)}}
	save := func(failed []string) {
		t.Helper()
		if _, err := s.Save(t.Context(), at, "fixture", []*swtele.Device{d}, failed); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want int, flags ...string) {
		t.Helper()
		var out, diag bytes.Buffer
		code := Run(t.Context(), append([]string{"--no-settings", "health", "--json"}, flags...), Env{Home: home, Stdout: &out, Stderr: &diag})
		if code != want || !strings.Contains(out.String(), "health.cpu") {
			t.Fatalf("%v code=%d, stderr=%s", flags, code, &diag)
		}
	}
	save(nil)
	check(0)
	check(3, "--fail-on", "high")
	check(0, "--fail-on", "critical")
	check(0, "--exclude", "site=hq,role=lab")
	var out, diag bytes.Buffer
	code := Run(t.Context(), []string{"--no-settings", "health", "--exclude-rule", "health.cpu", "--fail-on", "high", "--json"}, Env{Home: home, Stdout: &out, Stderr: &diag})
	if code != 0 || strings.Contains(out.String(), "health.cpu") {
		t.Fatalf("rule exclusion: %d %s %s", code, &out, &diag)
	}
	save([]string{"192.0.2.2"})
	check(1, "--fail-on", "high")
}

func TestScopedImportRebuildAndQueryMatchObservedDeviceIdentity(t *testing.T) {
	t.Parallel()
	home, root := t.TempDir(), t.TempDir()
	at := time.Now().Truncate(time.Second)
	for _, tc := range []struct{ ip, name, model string }{{"192.0.2.1", "core-a", "S5130"}, {"192.0.2.2", "lab-a", "S5130"}, {"192.0.2.3", "core-b", "S6520"}} {
		addr := netip.MustParseAddr(tc.ip)
		c := capture.Capture{Host: addr, Prompt: "<" + tc.name + ">", Outputs: []capture.Output{
			{Command: "display interface brief", Raw: "Brief information on interfaces in bridge mode:\n", RecordedAt: at},
			{Command: "display version", Raw: "H3C Comware Software, Version 7.1, Release 1000\nH3C " + tc.model + " uptime is 1 week\n", RecordedAt: at},
		}}
		if err := snapshot.WriteDir(t.Context(), filepath.Join(root, tc.ip), c); err != nil {
			t.Fatal(err)
		}
	}
	run := func(code int, args ...string) []byte {
		t.Helper()
		var out, diag bytes.Buffer
		got := Run(t.Context(), append([]string{"--no-settings", "--quiet", "--json"}, args...), Env{Home: home, Stdout: &out, Stderr: &diag})
		if got != code {
			t.Fatalf("%v: exit %d, stdout %s stderr %s", args, got, &out, &diag)
		}
		return out.Bytes()
	}
	sel := []string{"--select", "vendor=h3c model=S51* ip=192.0.2.1-3", "--exclude", "hostname=LAB-*"}
	var imported struct{ Result workflow.ImportResult }
	if err := json.Unmarshal(run(0, append([]string{"ledger", "import", root}, sel...)...), &imported); err != nil ||
		!slices.Equal(imported.Result.Manifest.SourceHosts, []string{"192.0.2.1"}) || imported.Result.Decoded != 1 {
		t.Fatalf("scoped import: %+v %v", imported, err)
	}
	if err := json.Unmarshal(run(0, "ledger", "rebuild"), &imported); err != nil || imported.Result.Decoded != 1 {
		t.Fatalf("rebuilt a different fleet: %+v %v", imported, err)
	}
	var status struct{ Result []deviceStatus }
	if err := json.Unmarshal(run(0, "collection", "status", "--select", "model=S51*", "--exclude", "hostname=LAB-*"), &status); err != nil || len(status.Result) != 1 || status.Result[0].Device.Name != "core-a" {
		t.Fatalf("status: %+v %v", status, err)
	}
	run(1, "ledger", "import", root, "--exclude", "ip=192.0.2.0/24")
}

func TestSnapshotPlatformFilterAndHistoricalIdentity(t *testing.T) {
	ctx := t.Context()
	root := t.TempDir()
	st, err := snapshot.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	d := device.Device{ID: "recorded", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "cisco_nxos", Name: "archived"}
	c := capture.Capture{Host: d.Mgmt, DeviceKey: cache.DeviceKey(d, ""), Outputs: []capture.Output{{Command: "show port-channel summary", Raw: "\n", RecordedAt: time.Now()}}}
	if err := st.Save(ctx, c); err != nil {
		t.Fatal(err)
	}
	if err := st.SetStatus(ctx, d.Mgmt, cache.Status{Receipt: &cache.Receipt{Device: d}}); err != nil {
		t.Fatal(err)
	}
	for _, platform := range []string{"nxos", "cisco_nxos"} {
		var out, diag bytes.Buffer
		code := Run(ctx, []string{"devices", "--no-settings", "--snapshot", root, "--select", "id=recorded,platform=" + platform, "--json"}, Env{Stdout: &out, Stderr: &diag, Home: t.TempDir()})
		var result struct {
			Result []struct {
				Device struct{ Identity device.Device }
			}
		}
		if code != ExitError || json.Unmarshal(out.Bytes(), &result) != nil || len(result.Result) != 1 || result.Result[0].Device.Identity.ID != d.ID || result.Result[0].Device.Identity.Platform != d.Platform {
			t.Fatalf("platform %s: %d %s %s", platform, code, &out, &diag)
		}
	}
}

func TestLegacySnapshotChecksInventoryBeforeUsingSpecificPlatform(t *testing.T) {
	home, root := t.TempDir(), t.TempDir()
	addr := netip.MustParseAddr("192.0.2.7")
	c := capture.Capture{Host: addr, Prompt: "<LAB-AC>", Outputs: []capture.Output{{Command: "display interface brief", Raw: "Brief information on interfaces in bridge mode:\n", RecordedAt: time.Now()}}}
	if err := snapshot.WriteDir(t.Context(), filepath.Join(root, addr.String()), c); err != nil {
		t.Fatal(err)
	}
	settings := filepath.Join(home, "swtele.yml")
	if err := os.WriteFile(settings, []byte("inventory: inventory.yml\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		match bool
	}{{"lab-ac.example.test", true}, {"reused-address.example.test", false}} {
		body := fmt.Sprintf("devices: [{id: inventory-id, name: %s, mgmt: 192.0.2.7, platform: h3c_wireless}]\n", tc.name)
		if err := os.WriteFile(filepath.Join(home, "inventory.yml"), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		var out, diag bytes.Buffer
		code := Run(t.Context(), []string{"--settings", settings, "devices", "--snapshot", root, "--select", "platform=h3c_wireless,id=inventory-id", "--json"}, Env{Home: home, Stdout: &out, Stderr: &diag})
		var result struct {
			Result []struct {
				Device struct{ Identity device.Device }
			}
		}
		found := json.Unmarshal(out.Bytes(), &result) == nil && len(result.Result) == 1 && result.Result[0].Device.Identity.ID == "inventory-id"
		if found != tc.match || code != ExitError {
			t.Fatalf("hostname %s: matched=%v code=%d %s", tc.name, found, code, &diag)
		}
	}
}

func TestSettingsValidateCollectionLimits(t *testing.T) {
	for _, tc := range []struct{ field, doc string }{{"parallel", "parallel: -1"}, {"workers", "workers: -2"}, {"device_timeout", "device_timeout: secret-invalid-value"}, {"ssh.login_timeout", "ssh: {login_timeout: -1s}"}, {"ssh.command_timeout", "ssh: {command_timeout: 0s}"}} {
		path := filepath.Join(t.TempDir(), "swtele.yml")
		if err := os.WriteFile(path, []byte(tc.doc), 0600); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{{"settings", "validate"}, {"report", "--snapshot", "missing"}} {
			var out, diag bytes.Buffer
			code := Run(t.Context(), append([]string{"--settings", path}, args...), Env{Stdout: &out, Stderr: &diag, Home: t.TempDir()})
			if code != 2 || !strings.Contains(diag.String(), tc.field) || strings.Contains(diag.String(), "secret-invalid-value") {
				t.Fatalf("%v: %d %s", args, code, &diag)
			}
		}
	}
}

func TestExclusionOfAnyObservedHostnameWins(t *testing.T) {
	t.Parallel()
	d := swtele.New(device.Device{Mgmt: netip.MustParseAddr("192.0.2.1"), Name: "inventory-name", Vendor: "Cisco"}, time.Now())
	d.System.Hostname = "observed-name"
	d.System.Model = "C9300"
	l := ledger.New("old", d.Observed, []*swtele.Device{d})
	for _, exclude := range []string{"hostname=inventory-name", "hostname=observed-name", "model=C93*"} {
		sel, err := device.ParseSelection([]string{"vendor=cisco"}, []string{exclude})
		if err != nil || len(l.Select(sel)) != 0 {
			t.Fatalf("exclusion %s failed, err=%v", exclude, err)
		}
	}
}

func TestPrintInventoryWithoutLedger(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "devices.yml")
	cfg := filepath.Join(root, "swtele.yml")
	for name, body := range map[string]string{
		file:                        "defaults: {site: hq}\ndevices:\n- {name: future, mgmt: 192.0.2.11, platform: unknown, vendor: H3C, model: S51, labels: {env: prod}}\n- {name: lab, mgmt: 192.0.2.12, vendor: H3C, model: S51}\n- {name: other, mgmt: 192.0.2.13, vendor: Cisco}\n",
		cfg:                         "inventory: devices.yml\ndata_dir: devices.yml/invalid\npolicy: absent.yml\n",
		filepath.Join(root, ".env"): "bad \x00",
	} {
		if err := os.WriteFile(name, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var out, diag bytes.Buffer
	env := Env{Home: root, Stdout: &out, Stderr: &diag}
	for _, args := range [][]string{
		{"inventory", "--settings", cfg, "--select", "vendor=h3c,model=S51", "--exclude", "hostname=lab", "--json"},
		{"inventory", "--settings", filepath.Join(root, "missing.yml"), "--file", file, "--select", "label:env=prod", "--format", "json"},
	} {
		out.Reset()
		var doc struct {
			Schema string
			Result []device.Device
		}
		if code := Run(t.Context(), args, env); code != 0 || json.Unmarshal(out.Bytes(), &doc) != nil || doc.Schema != "swtele.inventory.v1" || len(doc.Result) != 1 || doc.Result[0].Name != "future" || doc.Result[0].Site != "hq" {
			t.Fatalf("inventory %v: code %d, doc %s, diag %s", args, code, &out, &diag)
		}
	}
	out.Reset()
	if code := Run(t.Context(), []string{"inventory", "--file", file, "--select", "vendor=absent", "--json"}, env); code != 0 || !strings.Contains(out.String(), `"result": []`) {
		t.Fatalf("empty: %d %s", code, &out)
	}
	out.Reset()
	if code := Run(t.Context(), []string{"inventory", "--file", file, "--select", "192.0.2.11"}, env); code != 0 || !strings.Contains(out.String(), "future") || strings.Contains(out.String(), "192.0.2.12") {
		t.Fatalf("text: %d %s", code, &out)
	}
}
