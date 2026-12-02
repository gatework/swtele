package cli_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/failure"
	nsnap "github.com/gatework/netops/store/snapshot"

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

func versionSnapshot(t *testing.T, dir, address, release string, at time.Time) {
	t.Helper()
	c := capture.Capture{Host: netip.MustParseAddr(address), Prompt: "<leaf>", Outputs: []capture.Output{
		{Command: "display version", Raw: "H3C Comware Software, Version 7, Release " + release, RecordedAt: at},
		{Command: "display interface brief", Raw: "Brief information on interfaces in bridge mode:\n", RecordedAt: at},
	}}
	if err := nsnap.WriteDir(t.Context(), filepath.Join(dir, address), c); err != nil {
		t.Fatal(err)
	}
}

func TestEnvironmentQueriesFromCache(t *testing.T) {
	t.Parallel()
	home, snapshots := t.TempDir(), t.TempDir()
	dir := filepath.Join(home, ".gatework", "environments")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	inventory := "devices:\n  - {id: a, name: leaf-a, site: lab, platform: h3c, mgmt: 192.0.2.1}\n" +
		"  - {id: b, name: leaf-b, site: lab, platform: h3c, mgmt: 192.0.2.2}\n"
	for name, body := range map[string]string{
		"swtele.yml":               "environment: test\n",
		"environments/test.yml":    "inventory: devices.yml\nenv_file: missing.env\nruntime_ttl: 1h\n",
		"environments/devices.yml": inventory,
	} {
		if err := os.WriteFile(filepath.Join(home, ".gatework", name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	run := func(code int, args ...string) queryDocument {
		t.Helper()
		return runDocument(t, home, code, args...)
	}
	at := time.Now().UTC().Add(-time.Minute)
	versionSnapshot(t, snapshots, "192.0.2.1", "CACHE", at)
	versionSnapshot(t, snapshots, "192.0.2.2", "EXCLUDED", at)
	run(0, "cache", "import", snapshots, "--select", "site=lab", "--exclude", "id=b")
	latest := filepath.Join(home, ".local", "share", "gatework", "swtele", "environments", "test", "ledger", "LATEST")
	for _, offline := range []bool{false, true} {
		args := []string{"assets", "software", "site=lab", "--select", "id=a"}
		mode, source := "auto", cache.SourceReused
		if offline {
			args, mode, source = append(args, "--offline"), "offline", cache.SourceStored
		}
		doc := run(0, args...)
		fr := doc.Freshness
		if fr.Mode != mode || fr.Environment != "test" || fr.Batch != "" || len(fr.Devices) != 1 ||
			fr.Devices[0].Receipt.Source != source || !fr.Devices[0].Oldest.Equal(at) || !strings.Contains(string(doc.Result), "7 CACHE") {
			t.Fatalf("%s: wrong selected observation or provenance", mode)
		}
	}
	for _, args := range [][]string{{"device"}, {"locate", "192.0.2.90"}, {"path", "192.0.2.90", "192.0.2.91"}, {"report"}, {"topology"}, {"risk"}} {
		doc := run(1, append(args, "--offline", "--select", "id=a")...)
		if len(doc.Freshness.Devices) != 1 || doc.Freshness.Devices[0].Device.ID != "a" || doc.Freshness.Devices[0].Failure == "" || len(doc.Result) == 0 {
			t.Fatalf("%s: selection/freshness missing", args[0])
		}
	}
	// Authorize version collection so the cold member reports its real credential error.
	if err := os.WriteFile(filepath.Join(home, ".gatework", "swtele.yml"), []byte("environment: test\nextra_commands: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	mixed := run(1, "assets", "software", "--select", "id=a", "--select", "id=b")
	fs := mixed.Freshness.Devices
	if len(fs) != 2 || fs[0].Failure != "" || fs[1].Failure != failure.CodeNoCreds ||
		!strings.Contains(string(mixed.Result), "7 CACHE") || strings.Contains(string(mixed.Result), "leaf-b") {
		t.Fatal("mixed auto read lost its successful device or the unavailable device's failure")
	}
	if _, err := os.Stat(latest); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("ordinary reads created a ledger batch")
	}

	// The historical batch has different data and identity than today's inventory.
	old := t.TempDir()
	versionSnapshot(t, old, "192.0.2.1", "HISTORY", at.Add(-48*time.Hour))
	run(0, "ledger", "import", old, "--offline")
	id, err := os.ReadFile(latest)
	if err != nil {
		t.Fatal(err)
	}
	batch := strings.TrimSpace(string(id))
	if err := os.WriteFile(filepath.Join(dir, "devices.yml"), []byte(strings.ReplaceAll(inventory, "site: lab", "site: renamed")), 0600); err != nil {
		t.Fatal(err)
	}
	pin := run(0, "device", "--select", "site=lab", "--batch", batch)
	if pin.Freshness.Batch != batch || !strings.Contains(string(pin.Result), "7 HISTORY") {
		t.Fatal("pinned read did not use the historical identity and observation")
	}
	current := run(0, "assets", "software", "id=a", "--select", "site=renamed")
	if !strings.Contains(string(current.Result), "7 CACHE") || strings.Contains(string(current.Result), "7 HISTORY") {
		t.Fatal("auto read used a historical row")
	}
	run(1, "assets", "software", "id=b", "--select", "id=a", "--live")
	live := run(1, "assets", "software", "--select", "id=a", "--live")
	if string(live.Result) != "null" || len(live.Freshness.Devices) != 1 || live.Freshness.Devices[0].Failure != failure.CodeNoCreds {
		t.Fatal("failed live read substituted a cache or a ledger row")
	}
	for _, flags := range [][]string{{"--offline", "--live"}, {"--batch", batch, "--refresh"}, {"--batch", batch, "--live"}} {
		run(2, append([]string{"devices"}, flags...)...)
	}
	if err := os.Remove(latest); err != nil {
		t.Fatal(err)
	}
	pin = run(0, "device", "--batch", batch, "--select", "id=a")
	current = run(1, "device", "--offline", "--select", "id=a")
	if !strings.Contains(string(pin.Result), "7 HISTORY") || !strings.Contains(string(current.Result), "7 CACHE") {
		t.Fatal("loss of LATEST confused explicit history with current environment evidence")
	}
}
