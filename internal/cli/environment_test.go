package cli_test

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/inventory"
	"github.com/gatework/netops/v2/store/environment"
	nsnap "github.com/gatework/netops/v2/store/snapshot"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/sqlite"
	"github.com/gatework/swtele/history"
	"github.com/gatework/swtele/ledger"

	"github.com/gatework/swtele/internal/cli"
)

type queryDocument struct {
	Result    json.RawMessage
	Freshness struct {
		Mode, Environment, Batch string
		Devices                  []cache.Freshness
	}
}

func runDocument(t *testing.T, home string, want int, args ...string) queryDocument {
	t.Helper()
	var out, diag bytes.Buffer
	code := cli.Run(t.Context(), append([]string{"--json"}, args...), cli.Env{Home: home, Stdout: &out, Stderr: &diag})
	if code != want {
		t.Fatalf("%s: exit %d, want %d (%s)", args[0], code, want, &diag)
	}
	var doc queryDocument
	if out.Len() != 0 {
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
	}
	return doc
}

func writeRuntimeFixture(t *testing.T, home, dir string, c capture.Capture) {
	t.Helper()
	inv, err := inventory.ReadFile(t.Context(), filepath.Join(home, ".gatework", "environments", "devices.yml"))
	if err != nil {
		t.Fatal(err)
	}
	d, ok := inv.ByAddr(c.Host)
	if !ok {
		t.Fatal("fixture outside test inventory")
	}
	if err := nsnap.WriteExport(t.Context(), filepath.Join(dir, c.Host.String()), "test", d, c); err != nil {
		t.Fatal(err)
	}
}

func versionSnapshot(t *testing.T, home, dir, address, release string, at time.Time) {
	t.Helper()
	c := capture.Capture{Host: netip.MustParseAddr(address), Prompt: "<leaf>", Outputs: []capture.Output{
		{Command: "display version", Raw: "H3C Comware Software, Version 7, Release " + release + "\nH3C LAB uptime is 1 day 12 seconds", RecordedAt: at},
		{Command: "display interface brief", Raw: "Brief information on interfaces in bridge mode:\n", RecordedAt: at},
	}}
	writeRuntimeFixture(t, home, dir, c)
}

func importSnapshot(t *testing.T, home, dir, missing string) string {
	t.Helper()
	code := 0
	if missing != "" {
		code = 1
	}
	doc := runDocument(t, home, code, "cache", "import", dir)
	var r struct {
		Snapshot string
		Members  []nsnap.Member
	}
	if err := json.Unmarshal(doc.Result, &r); err != nil || r.Snapshot == "" {
		t.Fatalf("missing snapshot ID: %v", err)
	}
	for _, m := range r.Members {
		if m.Device.ID == missing && m.Status == "missing" && m.Reason == "not_in_source" {
			return r.Snapshot
		}
	}
	if missing != "" {
		t.Fatalf("missing member %q not accounted for", missing)
	}
	return r.Snapshot
}

func writeEnvironment(t *testing.T, home, inventory string) string {
	t.Helper()
	dir := filepath.Join(home, ".gatework", "environments")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"swtele.yml":               "environment: test\n",
		"environments/test.yml":    "inventory: devices.yml\nenv_file: missing.env\nruntime_ttl: 1h\n",
		"environments/devices.yml": inventory,
	} {
		if err := os.WriteFile(filepath.Join(home, ".gatework", name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestEnvironmentQueriesFromCache(t *testing.T) {
	t.Parallel()
	home, snapshots := t.TempDir(), t.TempDir()
	inventory := "devices:\n  - {id: a, name: leaf-a, site: lab, platform: h3c, mgmt: 192.0.2.1}\n" +
		"  - {id: b, name: leaf-b, site: lab, platform: h3c, mgmt: 192.0.2.2}\n"
	dir := writeEnvironment(t, home, inventory)
	run := func(code int, args ...string) queryDocument {
		t.Helper()
		return runDocument(t, home, code, args...)
	}
	absent := strings.Repeat("a", 64)
	run(2, "ledger", "build", "--snapshot", "invalid-id")
	run(2, "ledger", "build", "--snapshot", absent, "--config-snapshot", "./backups")
	run(1, "ledger", "build", "--snapshot", absent)
	at := time.Now().UTC().Add(-time.Minute)
	versionSnapshot(t, home, snapshots, "192.0.2.1", "CACHE", at)
	versionSnapshot(t, home, snapshots, "192.0.2.2", "EXCLUDED", at)
	run(0, "cache", "import", snapshots, "--select", "site=lab", "--exclude", "id=b")
	latest := filepath.Join((nboot.Env{Home: home, App: "swtele"}).ToolDir("test"), "ledger", "LATEST")
	cold := run(1, "assets", "software", "--select", "id=a")
	if cold.Freshness.Batch != "" || len(cold.Freshness.Devices) != 0 {
		t.Fatal("ordinary first read consulted unpublished device data")
	}
	stored := run(0, "assets", "software", "site=lab", "--select", "id=a", "--offline")
	fr := stored.Freshness
	if fr.Mode != "offline" || fr.Environment != "test" || len(fr.Devices) != 1 ||
		fr.Devices[0].Receipt.Source != cache.SourceStored || !fr.Devices[0].Oldest.Equal(at) || !strings.Contains(string(stored.Result), "7 CACHE") {
		t.Fatal("offline cache fallback lost observation provenance")
	}
	for _, args := range [][]string{{"device"}, {"locate", "192.0.2.90"}, {"path", "192.0.2.90", "192.0.2.91"}, {"report"}, {"topology"}, {"risk"}} {
		doc := run(1, append(args, "--offline", "--select", "id=a")...)
		if len(doc.Freshness.Devices) != 1 || doc.Freshness.Devices[0].Device.ID != "a" || doc.Freshness.Devices[0].Failure == "" || len(doc.Result) == 0 {
			t.Fatalf("%s: selection/freshness missing", args[0])
		}
	}
	if _, err := os.Stat(latest); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("ordinary reads created a ledger batch")
	}

	// The historical batch has different data and identity than today's inventory.
	old := t.TempDir()
	versionSnapshot(t, home, old, "192.0.2.1", "HISTORY", at.Add(-48*time.Hour))
	runtimeID := importSnapshot(t, home, old, "b")
	versionSnapshot(t, home, old, "192.0.2.2", "NO-BACKUP", at.Add(-48*time.Hour))
	allID := importSnapshot(t, home, old, "")
	configs := t.TempDir()
	if err := os.WriteFile(filepath.Join(configs, "leaf-a-192.0.2.1.txt"), []byte(" sysname recorded-leaf\n#\nreturn\n"), 0600); err != nil {
		t.Fatal(err)
	}
	configID := importSnapshot(t, home, configs, "b")
	if err := os.RemoveAll(configs); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(old); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "devices.yml"), []byte(strings.ReplaceAll(inventory, "site: lab", "site: renamed")), 0600); err != nil {
		t.Fatal(err)
	}
	overlay := run(1, "ledger", "build", "--snapshot", allID, "--config-snapshot", configID, "--select", "id=b", "--offline")
	var missingConfig struct {
		Decoded, Configured int
		Partial             []string
	}
	if err := json.Unmarshal(overlay.Result, &missingConfig); err != nil || missingConfig.Decoded != 1 || missingConfig.Configured != 0 ||
		len(missingConfig.Partial) != 1 || missingConfig.Partial[0] != "192.0.2.2" {
		t.Fatalf("missing configuration erased the runtime observation: %+v, %v", missingConfig, err)
	}
	built := run(1, "ledger", "build", "--snapshot", runtimeID, "--select", "site=lab", "--config-snapshot", configID, "--offline")
	var resultBatch struct {
		Configured int
		Failed     []string
		Batch      struct {
			Snapshot string `json:"snapshot_id"`
			Config   string `json:"config_snapshot_id"`
		}
	}
	if err := json.Unmarshal(built.Result, &resultBatch); err != nil || resultBatch.Configured != 1 || len(resultBatch.Failed) != 1 || resultBatch.Failed[0] != "192.0.2.2" || resultBatch.Batch.Snapshot != runtimeID || resultBatch.Batch.Config != configID {
		t.Fatalf("snapshot provenance: %s %v", built.Result, err)
	}
	run(1, "ledger", "build", "--snapshot", configID)
	id, err := os.ReadFile(latest)
	if err != nil {
		t.Fatal(err)
	}
	batch := strings.TrimSpace(string(id))
	pin := run(1, "device", "--select", "site=lab", "--batch", batch)
	if pin.Freshness.Batch != batch || len(pin.Freshness.Devices) != 2 || pin.Freshness.Devices[1].Device.ID != "b" || pin.Freshness.Devices[1].Failure != failure.CodeIncomplete || !strings.Contains(string(pin.Result), "7 HISTORY") || !strings.Contains(string(pin.Result), "recorded-leaf") || !strings.Contains(string(pin.Result), "file_mtime") {
		t.Fatal("pinned read did not use the historical identity and observation")
	}
	checkFrozenCollection(t, home, batch, runtimeID)
	current := run(0, "assets", "software", "id=a", "--select", "site=lab")
	if current.Freshness.Batch != batch || !strings.Contains(string(current.Result), "7 HISTORY") {
		t.Fatal("ordinary read did not use the latest publication")
	}
	run(1, "assets", "software", "id=b", "--select", "id=a", "--live")
	invalid := run(2, "assets", "software", "--select", "id=a", "--live")
	if string(invalid.Result) != "null" || len(invalid.Freshness.Devices) != 1 || invalid.Freshness.Devices[0].Failure != failure.CodeInvalid {
		t.Fatal("an explicitly missing environment file was classified as absent credentials")
	}
	if err := os.WriteFile(filepath.Join(dir, "missing.env"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	live := run(1, "assets", "software", "--select", "id=a", "--live")
	if string(live.Result) != "null" || len(live.Freshness.Devices) != 1 || live.Freshness.Devices[0].Failure != failure.CodeNoCreds {
		t.Fatal("failed live read substituted a cache or a ledger row")
	}
	for _, flags := range [][]string{{"--offline", "--live"}, {"--batch", batch, "--refresh"}, {"--batch", batch, "--live"}} {
		run(2, append([]string{"devices"}, flags...)...)
	}
	// A coherent replacement of a body and its sidecar is still outside the pinned set.
	profile, err := (nboot.Env{Home: home, App: "swtele"}).ReadEnvironment(t.Context(), "test", "")
	if err != nil {
		t.Fatal(err)
	}
	frozenSet, err := nsnap.OpenSet(t.Context(), profile.CacheDir, runtimeID)
	if err != nil {
		t.Fatal(err)
	}
	frozen := frozenSet.RuntimeDir()
	versionSnapshot(t, home, frozen, "192.0.2.1", "CHANGED", at)
	damaged := run(1, "ledger", "build", "--snapshot", runtimeID)
	if !strings.Contains(string(damaged.Result), "192.0.2.1") || !strings.Contains(string(damaged.Result), runtimeID) || strings.Contains(string(damaged.Result), `"batch"`) {
		t.Fatalf("lost failed member: %s", damaged.Result)
	}
	if unchanged, err := os.ReadFile(latest); err != nil || strings.TrimSpace(string(unchanged)) != batch {
		t.Fatal("failed replay changed LATEST", err)
	}
	if err := os.Remove(latest); err != nil {
		t.Fatal(err)
	}
	pin = run(0, "device", "--batch", batch, "--select", "id=a")
	ordinary := run(1, "device", "--select", "id=a")
	if strings.Contains(string(ordinary.Result), "7 CACHE") || strings.Contains(string(ordinary.Result), "7 HISTORY") {
		t.Fatal("a damaged pointer silently selected a source")
	}
	current = run(1, "device", "--offline", "--select", "id=a")
	if !strings.Contains(string(pin.Result), "7 HISTORY") || !strings.Contains(string(current.Result), "7 CACHE") {
		t.Fatal("loss of LATEST confused explicit history with current environment evidence")
	}
}

func TestUnsupportedConfigurationKeepsRuntime(t *testing.T) {
	t.Parallel()
	home, runtime, backups := t.TempDir(), t.TempDir(), t.TempDir()
	writeEnvironment(t, home, "devices:\n  - {id: edge, platform: hillstone, mgmt: 192.0.2.1}\n")
	host := netip.MustParseAddr("192.0.2.1")
	c := capture.Capture{Host: host, Prompt: "edge#", Outputs: []capture.Output{
		{Command: "show version", Raw: "StoneOS software, Version 5.5\nUptime is 1 day", RecordedAt: time.Now().UTC()},
	}}
	writeRuntimeFixture(t, home, runtime, c)
	if err := os.WriteFile(filepath.Join(backups, "edge-192.0.2.1.txt"), []byte("hostname edge\n"), 0600); err != nil {
		t.Fatal(err)
	}
	runID, configID := importSnapshot(t, home, runtime, ""), importSnapshot(t, home, backups, "")
	doc := runDocument(t, home, 1, "ledger", "build", "--snapshot", runID, "--config-snapshot", configID, "--offline")
	var result struct {
		Batch               struct{ Batch string }
		Decoded, Configured int
		Partial             []string
	}
	if err := json.Unmarshal(doc.Result, &result); err != nil || result.Decoded != 1 || result.Configured != 0 || len(result.Partial) != 1 {
		t.Fatalf("unsupported overlay: %+v, %v", result, err)
	}
	pin := runDocument(t, home, 0, "device", "--batch", result.Batch.Batch, "--select", "id=edge")
	if !strings.Contains(string(pin.Result), "config_unsupported") || !strings.Contains(string(pin.Result), "5.5") {
		t.Fatal("lost runtime or unsupported configuration status")
	}
}

func checkFrozenCollection(t *testing.T, home, batch, snapshot string) {
	t.Helper()
	f := cliFixture{env: cli.Env{Home: home}}
	type member struct {
		Device      device.Device
		Observed    time.Time    `json:"observed_at"`
		Attempt     time.Time    `json:"last_attempt"`
		Failure     failure.Code `json:"attempt_failure"`
		Gap         string       `json:"reason"`
		Unpublished bool         `json:"unpublished_attempt"`
	}
	var frozen struct {
		Batch    string
		Snapshot string `json:"snapshot_id"`
		Devices  []member
	}
	fixed := []string{"cache", "status", "--batch", batch, "--offline", "--json"}
	payload(t, f.run(t, 1, fixed...), &frozen)
	if frozen.Batch != batch || frozen.Snapshot != snapshot || len(frozen.Devices) != 2 || frozen.Devices[0].Device.ID != "a" || frozen.Devices[0].Observed.IsZero() || frozen.Devices[1].Device.ID != "b" || frozen.Devices[1].Gap == "" {
		t.Fatalf("historical collection membership: %+v", frozen)
	}
	at := time.Now().UTC().Add(time.Minute)
	profile, err := (nboot.Env{Home: home, App: "swtele"}).ReadEnvironment(t.Context(), "test", "")
	if err != nil {
		t.Fatal(err)
	}
	id := frozen.Devices[0].Device
	id.Site = "renamed"
	inv, _ := device.New([]device.Device{id})
	rc := &cache.Receipt{Device: id, Failure: failure.CodeNoCreds}
	if err := nsnap.NewFleet(profile.CacheDir, inv).SetStatus(t.Context(), id.Mgmt, cache.Status{LastAttempt: at, Failure: failure.CodeNoCreds, Receipt: rc}); err != nil {
		t.Fatal(err)
	}
	var current struct{ Devices []member }
	payload(t, f.run(t, 1, "cache", "status", "--collection", "--select", "id=a", "--json"), &current)
	if len(current.Devices) != 1 || !current.Devices[0].Unpublished || current.Devices[0].Failure != failure.CodeNoCreds || !current.Devices[0].Attempt.Equal(at) {
		t.Fatalf("latest attempt missing: %+v", current)
	}
	payload(t, f.run(t, 1, fixed...), &frozen)
	if !frozen.Devices[0].Attempt.IsZero() || frozen.Devices[0].Unpublished {
		t.Fatal("pinned status consumed a later attempt")
	}
	var assets []ledger.AssetObservation
	payload(t, f.run(t, 1, "assets", "history", "--batch", batch, "--json"), &assets)
	if len(assets) != 2 || assets[0].Device.ID != "a" || !strings.Contains(assets[0].Version, "HISTORY") || assets[1].Device.ID != "b" || assets[1].Status != "failed" {
		t.Fatalf("pinned asset evidence: %+v", assets)
	}
}

func TestLedgerBuildFreezesForwarding(t *testing.T) {
	t.Parallel()
	home, source := t.TempDir(), t.TempDir()
	writeEnvironment(t, home, "devices:\n  - {id: leaf, mgmt: 192.0.2.1, platform: h3c}\n")
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	versionSnapshot(t, home, source, "192.0.2.1", "R1", at)
	id := importSnapshot(t, home, source, "")
	routes := filepath.Join(source, "forwarding.json")
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(routes, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	table := `[{"vrf":"default","family":"ipv4","observed_at":"2026-01-02T11:04:05+08:00","coverage":"complete","entries":[{"prefix":"203.0.113.0/24","installed":true,"next_hops":[{"action":"discard"}]}]}]`
	write(`{"192.0.2.99":` + table + "}")
	runDocument(t, home, 1, "ledger", "build", "--snapshot", id, "--forwarding", routes)
	write(`{"192.0.2.1":` + table + "}")
	doc := runDocument(t, home, 0, "ledger", "build", "--snapshot", id, "--forwarding", routes)
	var result struct{ Batch struct{ Batch string } }
	if err := json.Unmarshal(doc.Result, &result); err != nil || result.Batch.Batch == "" {
		t.Fatalf("missing batch: %s (%v)", doc.Result, err)
	}
	batch := result.Batch.Batch
	write("{}")
	doc = runDocument(t, home, 0, "device", "192.0.2.1", "--batch", batch, "--offline")
	var devices []swtele.Device
	if err := json.Unmarshal(doc.Result, &devices); err != nil || len(devices) != 1 {
		t.Fatalf("device replay: %v, %d devices", err, len(devices))
	}
	tables := devices[0].L3.Forwarding
	if len(tables) != 1 || tables[0].VRF != "" || !tables[0].ObservedAt.Equal(at) || len(tables[0].Entries) != 1 || tables[0].Entries[0].NextHops[0].Action != "discard" {
		t.Fatalf("frozen forwarding = %+v", tables)
	}
	root := (nboot.Env{Home: home, App: "swtele"}).ToolDir("test")
	database := filepath.Join((nboot.Env{Home: home}).DataRoot(), "test.sqlite")
	exported := filepath.Join(t.TempDir(), "public.sqlite")
	if err := environment.Export(t.Context(), database, exported, false); err != nil {
		t.Fatal(err)
	}
	if err := environment.Read(t.Context(), exported, func(db *sql.DB) error {
		var got string
		if e := db.QueryRowContext(t.Context(), "SELECT action FROM v1_swtele_routes WHERE batch=? AND host=? AND prefix=?", batch, "192.0.2.1", tables[0].Entries[0].Prefix.String()).Scan(&got); e != nil {
			return e
		}
		if got != "discard" {
			t.Fatalf("unexpected published route action: %s", got)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	points, err := sqlite.BatchPoints(t.Context(), database)
	if err != nil {
		t.Fatal(err)
	}
	archive, manifest, err := sqlite.LoadBatch(t.Context(), database, points[batch])
	if err != nil || !manifest.ForwardingDigests["192.0.2.1"].Valid() {
		t.Fatalf("archived receipt: %v, %v", manifest.ForwardingDigests, err)
	}
	archived := archive.ByMgmt(netip.MustParseAddr("192.0.2.1"))
	if archived == nil || !reflect.DeepEqual(archived.L3.Forwarding, tables) {
		t.Fatal("SQLite replay changed frozen routes")
	}
	name := filepath.Join(root, "ledger", batch, "devices", "192.0.2.1.json")
	body, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	body = bytes.Replace(body, []byte("203.0.113.0/24"), []byte("198.51.100.0/24"), 1)
	if err := os.WriteFile(name, body, 0600); err != nil {
		t.Fatal(err)
	}
	runDocument(t, home, 1, "device", "192.0.2.1", "--batch", batch, "--offline")
}

func TestSoftwareDetailOfflineCacheMiss(t *testing.T) {
	t.Parallel()
	var rows []struct {
		Version, Coverage string
		Uptime            json.RawMessage `json:"uptime_seconds"`
	}
	home := t.TempDir()
	writeEnvironment(t, home, "devices:\n  - {id: lab, mgmt: 192.0.2.3, platform: h3c}\n")
	doc := runDocument(t, home, 1, "assets", "software", "--detail", "--offline")
	if err := json.Unmarshal(doc.Result, &rows); err != nil || len(rows) != 1 || rows[0].Coverage != "not_requested" || rows[0].Version != "" || string(rows[0].Uptime) != "null" {
		t.Fatalf("empty offline cache: %+v, %v", rows, err)
	}
}

func TestBackfillNeedsOnlyPublishedEvidence(t *testing.T) {
	t.Parallel()
	home, snapshots := t.TempDir(), t.TempDir()
	dir := writeEnvironment(t, home, "devices:\n  - {id: leaf, platform: h3c, mgmt: 192.0.2.1}\n")
	versionSnapshot(t, home, snapshots, "192.0.2.1", "SYNTHETIC", time.Now().UTC().Add(-time.Minute))
	id := importSnapshot(t, home, snapshots, "")
	runDocument(t, home, 0, "ledger", "build", "--snapshot", id, "--offline")
	// The named environment also references an unavailable credential file.
	if err := os.Remove(filepath.Join(dir, "devices.yml")); err != nil {
		t.Fatal(err)
	}
	doc := runDocument(t, home, 0, "ledger", "backfill")
	var result history.BackfillResult
	if err := json.Unmarshal(doc.Result, &result); err != nil || result.Indexed != 0 || result.Skipped != 1 {
		t.Fatalf("backfill: %+v: %v", result, err)
	}
}
