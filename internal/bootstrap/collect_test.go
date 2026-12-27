package bootstrap

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/budget"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/credential"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/secret"
	"github.com/gatework/netops/v2/store/recording"
	nsnap "github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/store"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/vendors"
)

// fakeDialer answers every command with a canned Comware output, or its
// own answer when it has one.
type fakeDialer struct {
	failOpen    int
	configReads int
	configText  string
	configErr   error
	asked       []string
	opened      []netip.Addr
	own         map[string]string
	offline     map[netip.Addr]bool
	recorded    *capture.Prompts
	stopAt      string
	at          time.Time
}

type fakeSession struct{ d *fakeDialer }

var answers = map[string]string{
	"display version":         "H3C Comware Software, Version 7.1, Release R1\nH3C LAB uptime is 3 hours\n",
	"display interface brief": "Brief information on interfaces in bridge mode:\nInterface            Link Speed   Duplex Type PVID Description\nGE1/0/1              UP   1G(a)   F(a)   A    10   pc\n",
	"display cpu-usage":       "Slot 1 CPU 0 CPU usage:\n      5% in last 5 seconds\n      4% in last 1 minute\n      3% in last 5 minutes\n",
}

func (f *fakeDialer) Open(ctx context.Context, d device.Device, fn func(context.Context, ops.Session) error) (error, error) {
	f.opened = append(f.opened, d.Mgmt)
	if f.offline[d.Mgmt] || f.failOpen == len(f.opened) {
		return errors.New("device unavailable"), nil
	}
	return fn(ctx, fakeSession{f}), nil
}

func (f *fakeDialer) CheckCredentials(ctx context.Context, _ device.Device) error { return ctx.Err() }

func (s fakeSession) Identity() cache.IdentityStatus { return cache.IdentityMatched }

func (s fakeSession) Collect(_ context.Context, cmds []string, _ *budget.Budget) (capture.Capture, error) {
	c := capture.Capture{Prompt: "<sw1>"}
	for _, cmd := range cmds {
		s.d.asked = append(s.d.asked, cmd)
		body, ok := s.d.own[cmd]
		if !ok {
			body = answers[cmd]
		}
		at := s.d.at
		if at.IsZero() {
			at = time.Now()
		}
		o := capture.Output{Command: cmd, Raw: cmd + "\n" + body + "<sw1>", Prompt: "<sw1>", RecordedPrompts: s.d.recorded, RecordedAt: at}
		if cmd == s.d.stopAt {
			o.Raw, o.Failure = "", failure.CodeTimeout
			c.Outputs = append(c.Outputs, o)
			return c, failure.New(failure.CodeTimeout, "collect")
		}
		c.Outputs = append(c.Outputs, o)
	}
	return c, nil
}
func (s fakeSession) ConfigCapture(ctx context.Context) (string, capture.Capture, error) {
	s.d.configReads++
	read, at := s.d.configText, s.d.at
	if read == "" {
		read = "sysname sw1\nreturn"
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}
	command := "display current-configuration"
	raw := capture.Capture{Prompt: "<sw1>", Outputs: []capture.Output{{Command: command, Raw: command + "\n" + read + "\n<sw1>", Prompt: "<sw1>", RecordedAt: at}}}
	return read, raw, s.d.configErr
}

func (fakeSession) Write(context.Context, change.Command) error { return nil }
func (fakeSession) Save(context.Context) error                  { return nil }
func (fakeSession) CanCheckpoint() bool                         { return false }
func (fakeSession) Checkpoint(context.Context, string) error    { return nil }
func (fakeSession) Rollback(context.Context, string) error      { return nil }

func TestCollect(t *testing.T) {
	t.Parallel()
	data := t.TempDir()
	rawDir := filepath.Join(data, "raw")
	raw, err := nsnap.Open(rawDir)
	if err != nil {
		t.Fatal(err)
	}
	fd := &fakeDialer{}
	sw := device.Device{ID: "sw1", Name: "sw1", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "h3c"}
	fw := device.Device{ID: "fw1", Name: "fw1", Mgmt: netip.MustParseAddr("192.0.2.2"), Platform: "fortinet"}
	c := &collector{creds: credential.Static{Username: "u", Password: secret.New("p")}, inv: fixtureInventory(t, sw, fw), raw: raw, configurations: t.TempDir(), snapshots: testSnapshots(t), liveDialer: func() (ops.Dialer, error) { return fd, nil }, workers: 2, timeout: time.Minute}

	st, err := store.Open(data)
	if err != nil {
		t.Fatal(err)
	}
	app := &workflow.App{Ledgers: st, Decoder: decoder{loc: time.UTC}, Inventory: c.inv.Inventory, Collector: c}
	var selected int
	var started, finished netip.Addr
	var ok bool
	events := workflow.CollectionEvents{
		Targets: func(n int) { selected = n }, Started: func(addr netip.Addr) { started = addr },
		Finished: func(addr netip.Addr, success bool) { finished, ok = addr, success },
	}
	cr, ir, err := app.Collect(t.Context(), device.Selector{}, nil, events)
	if selected != 1 || started != sw.Mgmt || finished != sw.Mgmt || !ok {
		t.Fatalf("progress targets=%d, started=%s, finished=%s success=%t", selected, started, finished, ok)
	}
	if err != nil {
		t.Fatal(err)
	}
	if cr.Devices != 2 || cr.Collected != 1 || ir.Decoded != 1 || fd.configReads != 1 || !slices.Equal(cr.Unsupported, []string{fw.Mgmt.String()}) {
		t.Fatalf("collect %+v import %+v", cr, ir)
	}
	if want := vendors.Profile("h3c", false); !slices.Equal(fd.asked, want) {
		t.Errorf("unexpected default command order: %v", fd.asked)
	}
	v, err := app.Open(t.Context(), "", false)
	if err != nil {
		t.Fatal(err)
	}
	d := v.Ledger.Device("sw1")
	if d == nil || d.RunningVersion() != "7.1 R1" || d.System.Uptime.Or(0) != 3*time.Hour || d.Interfaces.Get("GE1/0/1") == nil || d.System.CPU[0].Min5.V != 3 || d.Identity.Platform != "h3c" {
		t.Fatalf("ledger device %+v", d)
	}
}

func TestCollectWithoutCredentials(t *testing.T) {
	t.Parallel()
	fd := &fakeDialer{}
	sw := device.Device{ID: "sw1", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "h3c"}
	c := &collector{creds: credential.Env{Environ: map[string]string{}}, inv: fixtureInventory(t, sw), liveDialer: func() (ops.Dialer, error) { return fd, nil }}
	if _, err := c.Collect(t.Context(), device.Selector{}, nil, workflow.CollectionEvents{}); !errors.Is(err, ErrNoCredentials) || len(fd.asked) != 0 {
		t.Fatalf("err %v, asked %d commands", err, len(fd.asked))
	}
}

func TestWebhookRoutes(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfg := filepath.Join(dir, "swtele.yml")
	body := "data_dir: data\nwebhook:\n  url: https://hooks.example.net/swtele\n  secret_env: SWTELE_HOOK_KEY\n  min_severity: high\n"
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	env := nboot.Env{Home: dir, Environ: map[string]string{}}
	if _, err := Load(t.Context(), env, cfg); !errors.Is(err, ErrWebhookSecret) {
		t.Fatalf("missing secret: %v", err)
	}
	env.Environ["SWTELE_HOOK_KEY"] = "k"
	r, err := Load(t.Context(), env, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Routes) != 1 || r.Routes[0].Name != "webhook" || r.Routes[0].Filter.MinSeverity != assess.SeverityHigh {
		t.Errorf("routes %+v", r.Routes)
	}
}

// seedDir writes an imported snapshot directory of hosts, captured two
// days ago with the canned answers.
func seedDir(t *testing.T, at time.Time, hosts ...netip.Addr) string {
	t.Helper()
	dir := t.TempDir()
	for _, h := range hosts {
		c := capture.Capture{Host: h, Prompt: "<sw>"}
		for _, cmd := range []string{"display interface brief", "display cpu-usage"} {
			c.Outputs = append(c.Outputs, capture.Output{Command: cmd, Raw: cmd + "\n" + answers[cmd] + "<sw>", Prompt: "<sw>", RecordedAt: at})
		}
		if err := nsnap.WriteDir(t.Context(), filepath.Join(dir, h.String()), c); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestRefresh(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	sw1 := device.Device{ID: "sw1", Name: "sw1", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "h3c"}
	sw2 := device.Device{ID: "sw2", Name: "sw2", Mgmt: netip.MustParseAddr("192.0.2.2"), Platform: "h3c"}
	src := seedDir(t, now.Add(-48*time.Hour), sw1.Mgmt, sw2.Mgmt)

	data := t.TempDir()
	rawDir := filepath.Join(data, "raw")
	raw, err := nsnap.Open(rawDir)
	if err != nil {
		t.Fatal(err)
	}
	fd := &fakeDialer{own: map[string]string{"display cpu-usage": "Slot 1 CPU 0 CPU usage:\n     55% in last 5 seconds\n     50% in last 1 minute\n     45% in last 5 minutes\n"}}
	c := &collector{creds: credential.Static{Username: "u", Password: secret.New("p")}, inv: fixtureInventory(t, sw1, sw2), raw: raw, configurations: t.TempDir(), snapshots: testSnapshots(t), liveDialer: func() (ops.Dialer, error) { return fd, nil }, workers: 2, timeout: time.Minute}
	st, err := store.Open(data)
	if err != nil {
		t.Fatal(err)
	}
	app := &workflow.App{Ledgers: st, Decoder: decoder{loc: time.UTC}, Inventory: c.inv.Inventory,
		Collector: c, Refresher: c, OpenSource: Source}
	seed, err := Source(src)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := app.Build(t.Context(), seed, nil, device.Selector{}, ledger.Manifest{}); err != nil {
		t.Fatal(err)
	}
	v, err := app.Open(t.Context(), "", false)
	if err != nil {
		t.Fatal(err)
	}
	one := []*swtele.Device{v.Ledger.Device("sw1")}
	dims := []evidence.Dimension{swtele.DimCPU}

	res, nv, err := app.Refresh(t.Context(), v, workflow.RefreshRequest{Devices: one, Dims: dims, MaxAge: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if want := vendors.CommandsFor("h3c", dims, false); !slices.Equal(fd.asked, want) {
		t.Errorf("asked %v, want only %v", fd.asked, want)
	}
	if res.Batch == "" || nv.Manifest.Parent != v.Manifest.Batch || len(res.Refreshed) != 1 {
		t.Fatalf("refresh %+v manifest %+v", res, nv.Manifest)
	}
	d := nv.Ledger.Device("sw1")
	if d.System.CPU[0].Min5.V != 45 || d.Interfaces.Get("GE1/0/1") == nil {
		t.Errorf("refreshed device keeps other dimensions and renews cpu: cpu %+v", d.System.CPU)
	}
	if now.Sub(d.CollectedAt(swtele.DimCPU)) > time.Minute || now.Sub(d.CollectedAt(swtele.DimInterfaces)) < 47*time.Hour {
		t.Errorf("collected times %v", d.Collected)
	}
	old := filepath.Join(data, "ledger", v.Manifest.Batch, "devices", "192.0.2.2.json")
	fresh := filepath.Join(data, "ledger", nv.Manifest.Batch, "devices", "192.0.2.2.json")
	a, errA := os.Stat(old)
	b, errB := os.Stat(fresh)
	if errA != nil || errB != nil || !os.SameFile(a, b) {
		t.Errorf("untouched device is not a hard link of the parent's (%v %v)", errA, errB)
	}
	if m, err := st.Metrics(t.Context(), nv.Manifest.Batch); err != nil || m.Devices["192.0.2.1"].CPU.V != 45 || len(m.Devices) != 2 {
		t.Errorf("derived metrics %+v %v", m, err)
	}

	// Just collected: within --max-age, nothing is dialed again.
	fd.asked = nil
	again, same, err := app.Refresh(t.Context(), nv, workflow.RefreshRequest{Devices: []*swtele.Device{d}, Dims: dims, MaxAge: time.Hour})
	if err != nil || again.Batch != "" || same != nv || len(fd.asked) != 0 || len(again.Fresh) != 1 {
		t.Errorf("fresh refresh %+v asked %v err %v", again, fd.asked, err)
	}
	live, err := app.Live(t.Context(), one, dims)
	if err != nil {
		t.Fatal(err)
	}
	if len(live.Ledger.Devices()) != 1 || live.Ledger.Device("sw1").Interfaces.Get("GE1/0/1") != nil {
		t.Fatal("live query inherited devices or interfaces from the parent batch")
	}
	c.inv = fixtureInventory(t, sw1)
	partial, err := app.Live(t.Context(), v.Ledger.Devices(), dims)
	if err == nil || !strings.Contains(err.Error(), sw2.Mgmt.String()) || partial == nil || len(partial.Ledger.Devices()) != 1 || partial.Ledger.Device("sw1") == nil {
		t.Fatalf("mixed live collection: view %v, error %v", partial, err)
	}
	fd.own["display cpu-usage"] = ""
	if _, err := app.Live(t.Context(), one, dims); err == nil {
		t.Fatal("live query accepted a missing CPU observation")
	}
}

func TestCollectorParsesRecordingSettingsOnlyForLiveWork(t *testing.T) {
	env := map[string]string{"EXPECT_RECORD": "invalid"}
	c, err := newCollector(Config{}, func() (map[string]string, error) { return env, nil }, nil, t.TempDir(), t.TempDir(), testSnapshots(t), false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.liveDialer(); !errors.Is(err, recording.ErrConfig) {
		t.Fatalf("live dialer error = %v", err)
	}
}

func fixtureInventory(t *testing.T, devices ...device.Device) collectionInventory {
	t.Helper()
	inv, report := device.New(devices)
	if len(report.Rejected) > 0 {
		t.Fatalf("invalid test inventory: %+v", report.Rejected)
	}
	return collectible(inv)
}

func testSnapshots(t *testing.T) *nsnap.Store {
	t.Helper()
	s, err := nsnap.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSharedRuntimeKeepsRoundEvidenceSeparate(t *testing.T) {
	f := newOnlineFixture(t)
	inv := f.c.inv.Inventory
	fleet := nsnap.NewFleet(t.TempDir(), inv)
	f.c.snapshots = fleet
	d := f.c.inv.all[0]
	old := capture.Capture{Host: d.Mgmt, DeviceKey: cache.DeviceKey(d, d.Labels["view"]), Outputs: []capture.Output{{Command: "display version", Raw: "old", RecordedAt: time.Now().Add(-time.Hour)}}}
	if _, err := fleet.Merge(t.Context(), old); err != nil {
		t.Fatal(err)
	}
	res, err := f.c.Refresh(t.Context(), []netip.Addr{d.Mgmt}, []evidence.Dimension{swtele.DimCPU}, workflow.CollectionEvents{})
	if err != nil || len(res.Captures) != 1 || len(res.Captures[0].Outputs) != 1 || res.Captures[0].Outputs[0].Command != "display cpu-usage" {
		t.Fatalf("round evidence: %d captures, error %v", len(res.Captures), err)
	}
	merged, ok, err := fleet.Load(t.Context(), d.Mgmt)
	if err != nil || !ok || len(merged.Outputs) != 2 {
		t.Fatalf("shared cache: %d outputs, error %v", len(merged.Outputs), err)
	}
}

func TestOfflineLoadsInventoryWithoutCredentials(t *testing.T) {
	home := t.TempDir()
	files := map[string]string{"settings.yml": "inventory: devices.yml\n", "devices.yml": "devices:\n  - {id: leaf-one, mgmt: 192.0.2.1, platform: cisco_nxos, site: campus}\n"}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(home, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	r, err := LoadSettings(t.Context(), nboot.Env{Home: home}, Settings{Offline: true, Path: filepath.Join(home, "settings.yml"), EnvFile: filepath.Join(home, "missing.env")})
	if err != nil {
		t.Fatal(err)
	}
	d, ok := r.App.Inventory.ByAddr(netip.MustParseAddr("192.0.2.1"))
	if !ok || d.ID != "leaf-one" || d.Site != "campus" {
		t.Fatalf("lost identity: %+v", d)
	}
	if r.App.Collector != nil || r.App.Refresher != nil {
		t.Fatal("offline mode installed network collector")
	}
}

func TestCredentialFailureCauses(t *testing.T) {
	t.Parallel()
	d := device.Device{ID: "leaf", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "h3c"}
	c := &collector{inv: fixtureInventory(t, d), creds: credentialSource(func() (map[string]string, error) { return nil, nboot.ErrConfig })}
	denied := (operator.Operation{}).WithDeviceAuthorization(t.Context(), func(string, device.Device) bool { return false })
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	for _, tc := range []struct {
		ctx   context.Context
		cause error
		code  failure.Code
	}{
		{denied, operator.ErrDenied, failure.CodeRejected},
		{cancelled, context.Canceled, failure.CodeCancelled},
		{t.Context(), nboot.ErrConfig, failure.CodeInvalid},
	} {
		if err := c.CheckCredentials(tc.ctx, d); !errors.Is(err, tc.cause) || failure.Primary(err) != tc.code {
			t.Fatalf("preflight %s: %v", tc.code, err)
		}
		if err, _ := c.Open(tc.ctx, d, nil); !errors.Is(err, tc.cause) {
			t.Fatalf("open %s: %v", tc.code, err)
		}
		out, err := c.full(tc.ctx, []device.Device{d}, workflow.CollectionEvents{})
		if !errors.Is(err, tc.cause) || errors.Is(err, ErrNoCredentials) || len(out.Receipts) != 1 || out.Receipts[0].Failure != tc.code {
			t.Fatalf("receipt %s: %v", tc.code, err)
		}
	}
}

func TestCacheMembersIncludeSharedEnvironmentOverrides(t *testing.T) {
	t.Parallel()
	env := nboot.Env{App: App, Home: t.TempDir()}
	dir := filepath.Join(env.ConfigDir(), "environments")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"lab.yml": "inventory: devices.yml\n", "devices.yml": "devices:\n- {id: leaf, mgmt: 192.0.2.9, platform: h3c, site: original}\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	opts := Settings{Environment: "lab", Offline: true}
	r, err := LoadSettings(t.Context(), env, opts)
	if err != nil {
		t.Fatal(err)
	}
	addr := netip.MustParseAddr("192.0.2.9")
	if err := r.EditDevice(t.Context(), "update", addr, []string{"site"}, func(d *device.Device) { d.Site = "edited" }); err != nil {
		t.Fatal(err)
	}
	profile, members, err := CacheMembers(t.Context(), env, opts)
	if err != nil {
		t.Fatal(err)
	}
	if d, ok := members.ByAddr(addr); !ok || d.Site != "edited" || profile.Name != "lab" {
		t.Fatal("cache lookup ignored environment inventory override")
	}
}
