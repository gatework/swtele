package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/swtele"
)

func TestManagedEvidenceCommands(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	root := filepath.Join(t.TempDir(), "gatework")
	input := t.TempDir()
	env := Env{Home: t.TempDir(), Environ: map[string]string{"GATEWORK_HOME": root, "GATEWORK_ENVIRONMENT": "lab"}}
	config := filepath.Join(root, "environments", "lab", "config")
	if err := os.MkdirAll(config, 0700); err != nil {
		t.Fatal(err)
	}
	for file, body := range map[string]string{
		filepath.Join(root, "gatework.yml"):      fmt.Sprintf("layout_version: %d\n", nboot.LayoutVersion),
		filepath.Join(config, "environment.yml"): "inventory: nonexistent.yml\n",
	} {
		if err := os.WriteFile(file, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	round := refreshInputs(t, time.Now().UTC())
	ids, err := round.Targets(device.Selector{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	d := ids[0].Normalize()
	raw := round.input
	raw.DeviceKey = cache.DeviceKey(d, "")
	raw.Outputs = raw.Outputs[1:]
	raw.Outputs[0].Identity = cache.IdentityMatched
	raw.Outputs[0].CollectionID = "original-attempt"
	rc := ops.Receipt(d, ops.CommandSet{swtele.DimCPU: {"display cpu-usage"}}, []evidence.Dimension{swtele.DimCPU}, raw, cache.SourceCollected, nil)
	m, err := environment.AttestedMember(rc, raw)
	if err != nil {
		t.Fatal(err)
	}
	c := environment.NewCollection("swtele", time.Now().UTC())
	c.Finished = time.Now().UTC()
	c.Devices = []environment.Member{m}
	if err := environment.Publish(ctx, input, "lab", c); err != nil {
		t.Fatal(err)
	}
	path, err := environment.Path(input, "lab")
	if err != nil {
		t.Fatal(err)
	}
	run := func(want int, cmd string, args ...string) map[string]any {
		t.Helper()
		var stdout, stderr bytes.Buffer
		env.Stdout = &stdout
		env.Stderr = &stderr
		argv := append([]string{"evidence", cmd, "--json", "--source-db", path}, args...)
		code := Run(ctx, argv, env)
		var doc struct {
			Operation string
			Status    string
			Result    map[string]any
		}
		if code != want || json.Unmarshal(stdout.Bytes(), &doc) != nil || doc.Operation != "swtele.evidence."+cmd {
			t.Fatalf("%v: %d want %d, %s %s", argv, code, want, &stdout, &stderr)
		}
		for _, private := range []string{"192.0.2.1", raw.Outputs[0].Command, path, "original-attempt"} {
			if strings.Contains(stdout.String(), private) {
				t.Fatal("private data in envelope")
			}
		}
		if want == 1 && doc.Result != nil && doc.Status != "partial" {
			t.Fatal("missing partial status", doc.Status)
		}
		return doc.Result
	}
	run(2, "show")
	run(2, "verify", "--collection-id", "../untrusted")
	run(2, "list", "--limit", "0")
	if rows, ok := run(0, "list")["items"].([]any); !ok || len(rows) != 1 {
		t.Fatal("missing acquisition")
	}
	if got := run(0, "show", "--collection-id", c.ID); got["collection_id"] != c.ID {
		t.Fatal(got)
	}
	if got := run(0, "verify", "--collection-id", c.ID); got["verified"] != true || got["outputs"] != float64(1) {
		t.Fatal(got)
	}
	if got := run(0, "rebuild", "--collection-id", c.ID, "--dry-run"); got["dry_run"] != true {
		t.Fatal(got)
	}
	if _, err := os.Stat(filepath.Join(root, "environments", "lab", "data")); !os.IsNotExist(err) {
		t.Fatal("preview created data")
	}
	if got := run(0, "rebuild", "--collection-id", c.ID); got["latest_updated"] != false || got["projection_status"] != "isolated" || got["ledger_batch"] == "" || got["complete"] != float64(1) {
		t.Fatal(got)
	}
	run(1, "rebuild", "--collection-id", c.ID)
	d.ID = "unavailable"
	d.Mgmt = netip.MustParseAddr("192.0.2.2")
	c.ID = "swtele-with-gaps"
	c.Devices = append(c.Devices, environment.Member{Device: d, Receipt: cache.Receipt{Device: d, Source: cache.SourceUnavailable, Failure: failure.CodeTimeout}})
	if err := environment.Publish(ctx, input, "lab", c); err != nil {
		t.Fatal(err)
	}
	got := run(1, "rebuild", "--collection-id", c.ID)
	if got["failed"] != float64(1) || got["decoded"] != float64(1) || got["ledger_batch"] == "" {
		t.Fatal(got)
	}
}
