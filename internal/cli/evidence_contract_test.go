package cli_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/store"
	"github.com/gatework/swtele/catalog"
	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/internal/cli"
	"github.com/gatework/swtele/ledger"
)

type cliFixture struct {
	env       cli.Env
	out, diag bytes.Buffer
}

func (f *cliFixture) run(t *testing.T, code int, args ...string) []byte {
	t.Helper()
	f.out.Reset()
	f.diag.Reset()
	f.env.Stdout = &f.out
	f.env.Stderr = &f.diag
	if got := cli.Run(t.Context(), args, f.env); got != code {
		t.Fatalf("%v: exit %d want %d: %s %s", args, got, code, &f.diag, &f.out)
	}
	return f.out.Bytes()
}
func payload(t *testing.T, b []byte, v any) {
	t.Helper()
	var doc struct{ Result json.RawMessage }
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(doc.Result, v); err != nil {
		t.Fatal(err)
	}
}

func TestReadOnlyLedgerQueryAndRowOrder(t *testing.T) {
	t.Parallel()
	f := cliFixture{env: cli.Env{Home: t.TempDir()}}
	root := (nboot.Env{Home: f.env.Home, App: "swtele"}).ToolDir("")
	for _, args := range [][]string{{"ledger", "list"}, {"network", "scope", "list"}, {"inventory", "list"}, {"assets", "history"}, {"history", "192.0.2.1"}} {
		f.run(t, 0, append(args, "--offline", "--json")...)
	}
	f.run(t, 1, "cache", "status", "--collection", "--offline", "--json")
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatalf("empty query created data: %v", err)
	}
	st, err := store.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	var devs []*swtele.Device
	for _, host := range []struct {
		ip       byte
		platform string
	}{{3, "cisco_ios"}, {2, "cisco_xe"}, {11, "panos"}} {
		n := host.ip
		id := device.Device{ID: fmt.Sprint("sw-", n), Mgmt: netip.AddrFrom4([4]byte{192, 0, 2, n}), Platform: host.platform}
		d := swtele.New(id, at)
		d.Observe(swtele.DimSystem, evidence.StatusComplete)
		d.Collect(swtele.DimSystem, at)
		d.System.Model = fmt.Sprintf("model-%02d", n)
		d.Observe(swtele.DimCPU, evidence.StatusComplete)
		d.Collect(swtele.DimCPU, at)
		d.System.CPU = []swtele.CPULoad{{Now: swtele.Some(float64(n))}}
		devs = append(devs, d)
	}
	m, err := st.Save(t.Context(), at, "fixture", devs, nil)
	if err != nil {
		t.Fatal(err)
	}
	fs := []string{"devices", "--batch", m.Batch, "--sort", "地址", "--desc-order"}
	var rows []struct{ Mgmt netip.Addr }
	for _, tc := range []struct {
		filter []string
		addr   string
	}{
		{[]string{"--platform", "palo_alto"}, "192.0.2.11"},
		{[]string{"--select", "platform=palo_alto"}, "192.0.2.11"},
		{[]string{"platform=palo_alto"}, "192.0.2.11"},
		{[]string{"--select", "platform=cisco_ios"}, "192.0.2.3"},
	} {
		args := append([]string{"devices", "--batch", m.Batch, "--json"}, tc.filter...)
		payload(t, f.run(t, 0, args...), &rows)
		if len(rows) != 1 || rows[0].Mgmt.String() != tc.addr {
			t.Fatalf("platform filter %v: got %+v, want %s", tc.filter, rows, tc.addr)
		}
	}
	payload(t, f.run(t, 0, append(fs, "--limit", "1", "--json")...), &rows)
	if len(rows) != 1 || rows[0].Mgmt.String() != "192.0.2.11" {
		t.Fatalf("wrong ordered JSON: %+v", rows)
	}
	got, err := csv.NewReader(strings.NewReader(string(f.run(t, 0, append(fs, "--limit", "1", "--format", "csv")...)))).ReadAll()
	if err != nil || len(got) != 2 || got[1][1] != rows[0].Mgmt.String() {
		t.Fatalf("CSV order %v: %v", got, err)
	}
	payload(t, f.run(t, 0, append(fs, "--limit", "0", "--format", "json")...), &rows)
	if len(rows) != 3 || rows[2].Mgmt.String() != "192.0.2.2" {
		t.Fatal("unlimited descending order lost")
	}
	var groups []struct {
		Model   string
		Devices int
	}
	payload(t, f.run(t, 0, "assets", "hardware", "--batch", m.Batch, "--sort", "型号", "--desc-order", "--limit", "1", "--json"), &groups)
	if len(groups) != 1 || groups[0].Model != "model-11" || groups[0].Devices != 1 {
		t.Fatalf("wrong hardware groups: %+v", groups)
	}
	dir := filepath.Join(root, "ledger", m.Batch)
	index := filepath.Join(dir, "metrics-index.json")
	if err := os.WriteFile(index, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	f.run(t, 0, "trend", "--offline", "--select", "id=sw-11", "--batch", m.Batch, "--metric", "cpu", "--json")
	// The optional index can also be unreadable while the authoritative metrics are intact.
	if err := os.Remove(index); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(index, 0700); err != nil {
		t.Fatal(err)
	}
	f.run(t, 0, "trend", "--offline", "--select", "id=sw-11", "--batch", m.Batch, "--metric", "cpu", "--json")
	if err := os.Remove(filepath.Join(dir, "metrics.json")); err != nil {
		t.Fatal(err)
	}
	// A missing released sidecar can be derived from exactly the selected member.
	if err := os.Remove(filepath.Join(dir, "devices", "192.0.2.3.json")); err != nil {
		t.Fatal(err)
	}
	before := tree(t, root)
	f.run(t, 0, "trend", "--offline", "--select", "ip=192.0.2.11", "--batch", m.Batch, "--metric", "cpu", "--json")
	var history []ledger.AssetObservation
	payload(t, f.run(t, 0, "assets", "history", "--select", "id=sw-11", "--batch", m.Batch, "--json"), &history)
	if len(history) != 1 || history[0].Device.ID != "sw-11" {
		t.Fatalf("file-only asset history %+v", history)
	}
	if !reflect.DeepEqual(tree(t, root), before) {
		t.Fatal("reading file-only history or deriving absent metrics wrote data")
	}
}

func tree(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			out[path] = "dir"
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		stat, err := d.Info()
		if err != nil {
			return err
		}
		out[path] = fmt.Sprintf("%x:%d", sha256.Sum256(b), stat.ModTime().UnixNano())
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestInventorySyncCommitsOnlyCompleteNetdiscoResponses(t *testing.T) {
	t.Parallel()
	var fail atomic.Bool
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		hits.Add(1)
		if req.Header.Get("Authorization") != "Apikey fixture" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if req.URL.Query().Get("offset") == "0" {
			if fail.Load() {
				fmt.Fprint(w, `[{"ip":"192.0.2.3","name":"uncommitted","vendor":"H3C","model":"S12508"}]`)
				return
			}
			fmt.Fprint(w, `[{"ip":"192.0.2.2","name":"fetched","vendor":"H3C","model":"S12508"}]`)
			return
		}
		if fail.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		fmt.Fprint(w, "[]")
	}))
	t.Cleanup(srv.Close)
	home := t.TempDir()
	dir := writeEnvironment(t, home, "devices:\n- {id: local, mgmt: 192.0.2.1, platform: h3c}\n")
	if err := os.WriteFile(filepath.Join(dir, "missing.env"), []byte("ND_API_KEY=from-file\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settings := "environment: test\nnetdisco:\n  source: http\n  allow_insecure_http: true\n  url: " + srv.URL + "\n"
	if err := os.WriteFile(filepath.Join(home, ".gatework", "swtele.yml"), []byte(settings), 0600); err != nil {
		t.Fatal(err)
	}
	f := cliFixture{env: cli.Env{Home: home, Environ: map[string]string{"ND_API_KEY": "fixture"}}}
	f.run(t, 2, "inventory", "sync", "--offline")
	if hits.Load() != 0 {
		t.Fatal("offline sync contacted Netdisco")
	}
	var receipt struct{ Changes struct{ Added int } }
	payload(t, f.run(t, 0, "inventory", "sync", "--json"), &receipt)
	var before, after []struct {
		device.Device
		Sources []string
	}
	payload(t, f.run(t, 0, "inventory", "list", "--offline", "--json"), &before)
	if receipt.Changes.Added != 1 || len(before) != 2 || before[0].ID != "local" ||
		before[1].Name != "fetched" || !reflect.DeepEqual(before[1].Sources, []string{"netdisco"}) {
		t.Fatalf("sync receipt %+v, inventory %+v", receipt, before)
	}
	fail.Store(true)
	f.run(t, 1, "inventory", "sync", "--json")
	payload(t, f.run(t, 0, "inventory", "list", "--offline", "--json"), &after)
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("failed sync changed inventory from %+v to %+v", before, after)
	}
	r, err := bootstrap.LoadSettings(t.Context(), nboot.Env{Home: home, Environ: f.env.Environ}, bootstrap.Settings{})
	if err != nil {
		t.Fatal(err)
	}
	requests := hits.Load()
	now := time.Now()
	if warning, err := r.PrepareWatch(t.Context(), now); warning != nil || err != nil || hits.Load() != requests {
		t.Fatalf("fresh inventory resynchronized: %v, %v, requests %d", warning, err, hits.Load())
	}
	if warning, err := r.PrepareInventory(t.Context(), now, true); warning == nil || err != nil || hits.Load() <= requests {
		t.Fatalf("manual collection did not attempt a fresh Netdisco sync: %v %v", warning, err)
	}
	requests = hits.Load()
	if warning, err := r.PrepareWatch(t.Context(), now.Add(25*time.Hour)); warning == nil || err != nil || hits.Load() <= requests {
		t.Fatalf("overdue failed sync: %v, %v, requests %d", warning, err, hits.Load())
	}
	if d, ok := r.Inventory.ByAddr(netip.MustParseAddr("192.0.2.2")); !ok || d.Name != "fetched" {
		t.Fatal("failed watch sync lost the last complete source")
	}
}

func TestHistoricalNetworkAndInventoryScope(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	writeEnvironment(t, home, "devices:\n- {id: shared, name: shared, mgmt: 192.0.2.1, platform: h3c}\n")
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	f := cliFixture{env: cli.Env{Home: home, Now: func() time.Time { return at }}}
	root := (nboot.Env{Home: home, App: "swtele"}).DataRoot()
	var detail struct {
		device.Device
		ManualFields []string                 `json:"manual_fields"`
		SourceValues map[string]device.Device `json:"source_values"`
	}
	show := func() {
		t.Helper()
		clear(detail.SourceValues)
		detail.Device = device.Device{}
		payload(t, f.run(t, 0, "inventory", "show", "::ffff:192.0.2.1", "--offline", "--json"), &detail)
	}
	show()
	if detail.Name != "shared" || detail.SourceValues["yaml"].Name != "shared" {
		t.Fatalf("YAML-only read: %+v", detail)
	}
	f.run(t, 0, "network", "subnet", "list", "--json")
	f.run(t, 0, "inventory", "list", "--json")
	f.run(t, 2, "inventory", "sync", "--offline")
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatal("cold named reads wrote local storage", err)
	}
	for _, id := range []string{"prod", "test"} {
		f.run(t, 0, "network", "scope", "add", id, "--kind", "vrf")
		f.run(t, 0, "network", "subnet", "add", id+"-net", "--scope", id, "--cidr", "192.0.2.3/24")
	}
	f.run(t, 2, "network", "subnet", "show", "192.0.2.9")
	f.run(t, 2, "network", "scope", "remove", "prod")
	var net catalog.Subnet
	payload(t, f.run(t, 0, "network", "subnet", "show", "192.0.2.9", "--scope", "prod", "--json"), &net)
	if net.ID != "prod-net" || net.CIDR != "192.0.2.0/24" {
		t.Fatal(net)
	}
	at = at.Add(time.Hour)
	f.run(t, 0, "network", "subnet", "update", "prod-net", "--gateway", "192.0.2.254")
	var old catalog.Subnet
	payload(t, f.run(t, 0, "network", "subnet", "show", "prod-net", "--at", at.Add(-time.Second).Format(time.RFC3339), "--json"), &old)
	if old.Gateway != "" || old.ValidTo != at {
		t.Fatal("lost historical declaration", old)
	}
	f.run(t, 0, "inventory", "update", "192.0.2.1", "--name", "site-label")
	f.run(t, 0, "inventory", "update", "192.0.2.1", "--site", "")
	show()
	if detail.Name != "site-label" || !reflect.DeepEqual(detail.ManualFields, []string{"name", "site"}) {
		t.Fatalf("explicit overrides: %+v", detail)
	}
	f.run(t, 2, "inventory", "update", "192.0.2.1", "--name", "ignored", "--inherit", "name")
	f.run(t, 0, "inventory", "update", "192.0.2.1", "--inherit", "name,site")
	show()
	if detail.Name != "shared" || len(detail.ManualFields) != 0 || len(detail.SourceValues) != 1 {
		t.Fatalf("released overrides: %+v", detail)
	}
	f.run(t, 0, "inventory", "add", "192.0.2.71", "--id", "manual", "--platform", "h3c")
	var inv []struct {
		device.Device
		Disabled bool
	}
	payload(t, f.run(t, 0, "inventory", "list", "--select", "id=manual", "--json"), &inv)
	if len(inv) != 1 || inv[0].ID != "manual" {
		t.Fatal("missing inventory addition", inv)
	}
	f.run(t, 0, "inventory", "remove", "192.0.2.71")
	payload(t, f.run(t, 0, "inventory", "list", "--disabled", "--json"), &inv)
	if len(inv) != 1 || !inv[0].Disabled {
		t.Fatal("missing disabled enrollment", inv)
	}
	f.run(t, 0, "inventory", "restore", "192.0.2.71")
	before := tree(t, root)
	f.run(t, 0, "cache", "status", "--select", "id=manual", "--json")
	if !reflect.DeepEqual(tree(t, root), before) {
		t.Fatal("cache status modified environment catalog")
	}
	if b := f.run(t, 0, "--no-settings", "network", "scope", "list", "--json"); bytes.Contains(b, []byte("prod")) {
		t.Fatal("cross-environment declaration")
	}
}

type failedWriter struct{}

func (failedWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
func TestCommandBoundary(t *testing.T) {
	t.Parallel()
	f := cliFixture{env: cli.Env{Home: t.TempDir()}}
	f.run(t, 2, "network", "scope", "typo", "--help")
	for _, tc := range []struct {
		args []string
		flag string
	}{
		{[]string{"report", "--format", "csv", "--export", filepath.Join(f.env.Home, "output.md")}, "--format"},
		{[]string{"devices", "--collect", "--cpu-above", "101"}, "--cpu-above"},
		{[]string{"optics", "--collect", "--abnormal-margin", "NaN"}, "--abnormal-margin"},
		{[]string{"ledger", "list", "--batch", ""}, "--batch"},
	} {
		if body := f.run(t, 2, tc.args...); len(body) != 0 || !strings.Contains(f.diag.String(), tc.flag) {
			t.Fatalf("%v returned %s, %s", tc.args, body, &f.diag)
		}
	}
	if files, err := os.ReadDir(f.env.Home); err != nil || len(files) > 0 {
		t.Fatalf("invalid query created files: %v, %v", files, err)
	}
	env := cli.Env{Home: f.env.Home, Stdout: failedWriter{}, Stderr: io.Discard}
	for _, args := range [][]string{{"--help"}, {"ledger", "list"}, {"settings", "validate", "--json"}} {
		if code := cli.Run(t.Context(), args, env); code != 1 {
			t.Fatal(args, code)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if code := cli.Run(ctx, []string{"ledger", "list"}, cli.Env{Home: f.env.Home, Stdout: io.Discard, Stderr: io.Discard}); code != 130 {
		t.Fatal(code)
	}
}
