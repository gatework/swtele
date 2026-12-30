package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
)

func TestCollectionPreviewDoesNotRequireCredentialsOrStorage(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	dir := filepath.Join(home, ".gatework")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{"swtele.yml": "inventory: devices.yml\n", "devices.yml": "devices:\n - {id: switch, platform: cisco_ios, mgmt: 192.0.2.1}\n - {id: unknown, platform: custom, mgmt: 192.0.2.2}\n"}
	for n, body := range files {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var out, diag bytes.Buffer
	code := Run(t.Context(), []string{"collect", "--dry-run", "--json", "--offline", "--env-file", filepath.Join(dir, "absent")}, Env{Home: home, Stdout: &out, Stderr: &diag})
	if code != 0 {
		t.Fatalf("dry-run exited %d: %s", code, &diag)
	}
	var doc struct{ Result bootstrap.CollectionPlan }
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	rows := doc.Result.Devices
	if doc.Result.InventorySize != 2 || len(rows) != 2 || !slices.Contains(rows[0].Commands, "show version") || len(rows[0].ConfigCommands) == 0 || rows[1].Status != "unsupported" {
		t.Fatalf("bad device plan: %+v", rows)
	}
	if _, err := collection.DecodePreview(map[string]any{"result": doc.Result, "status": "ok"}); err == nil {
		t.Fatal("unsupported member admitted for synchronous refresh")
	}
	t.Cleanup(func() {
		if _, err := os.Stat((nboot.Env{Home: home, App: "swtele"}).ToolDir("")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("preview initialized data: %v", err)
		}
	})
}

func TestPreparationRequiresTwoDistinctSamples(t *testing.T) {
	t.Parallel()
	id := device.Device{ID: "edge", Platform: "h3c", Mgmt: netip.MustParseAddr("192.0.2.1")}
	at := time.Date(2026, 1, 1, 1, 0, 0, 0, time.UTC)
	view := func(batch string, at time.Time) *workflow.View {
		d := swtele.New(id, at)
		for _, dim := range []evidence.Dimension{swtele.DimVersion, swtele.DimCounters, swtele.DimInterfaces} {
			d.Observe(dim, evidence.StatusComplete)
			d.Collect(dim, at)
		}
		return &workflow.View{Ledger: ledger.New(batch, at, []*swtele.Device{d}), Manifest: ledger.Manifest{Batch: batch, Devices: []string{id.Mgmt.String()}}}
	}
	a := &app{}
	a.root()
	r := &bootstrap.Resources{App: &workflow.App{}}
	before, after := view("a", at), view("b", at.Add(time.Minute))
	for _, tc := range []struct {
		v     *workflow.View
		prior int
	}{{after, 1}, {after.WithPrevious(after), 1}, {after.WithPrevious(before), 0}} {
		for _, q := range a.collectionReadiness(tc.v, r, device.Selector{}) {
			switch q.Command {
			case "assets software":
				if q.Ready != 1 {
					t.Fatal("version lost readiness")
				}
			case "trend", "errors --growing":
				if q.NeedsBaseline != tc.prior || q.Ready != 1-tc.prior {
					t.Fatalf("%s: %+v", q.Command, q)
				}
			}
		}
	}
}

func TestGrowthWithoutCounterSupport(t *testing.T) {
	t.Parallel()
	p := devicePreparation{status: map[evidence.Dimension]evidence.Status{
		swtele.DimInterfaces: evidence.StatusComplete, swtele.DimCounters: evidence.StatusUnsupported,
	}}
	q := queryPreparation{Gaps: map[string]int{}}
	q.count(p, requirement{dims: []evidence.Dimension{swtele.DimInterfaces, swtele.DimCounters}, baseline: swtele.DimCounters})
	if q.NotApplicable != 1 || q.NeedsBaseline != 0 || len(q.Gaps) > 0 {
		t.Fatalf("unsupported counter comparison: %+v", q)
	}
}

func TestDimensionPreviewIsOfflineAndScoped(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	config := filepath.Join(home, ".gatework")
	if err := os.Mkdir(config, 0700); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{"swtele.yml": "inventory: devices.yml\n", "devices.yml": "devices:\n - {id: a, platform: h3c, mgmt: 192.0.2.1}\n - {id: b, platform: h3c, mgmt: 192.0.2.2}\n"}
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(config, name), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name string
		args []string
		want int
	}{
		{"no implicit fleet", []string{"collect"}, ExitUsage},
		{"watch needs selection", []string{"watch", "--once"}, ExitUsage},
		{"query collect needs selection", []string{"devices", "--collect", "--exclude=id=b"}, ExitUsage},
		{"blank positional", []string{"collect", "--dry-run", " "}, ExitUsage},
		{"negative only", []string{"collect", "--exclude=id=b"}, ExitUsage},
		{"conflicting all", []string{"collect", "--all", "id=a"}, ExitUsage},
		{"unknown dimension", []string{"collect", "--dry-run", "--dimension=bogus"}, ExitUsage},
		{"empty preview", []string{"collect", "--dry-run", "--dimension=cpu", "--select=id=absent"}, ExitOK},
		{"empty default preview", []string{"collect", "--dry-run", "--select=id=absent"}, ExitOK},
		{"selected", []string{"collect", "--offline", "--dry-run", "--dimension=cpu", "--dimension=cpu", "--select=id=a"}, ExitOK},
		{"exclude", []string{"collect", "--offline", "--dry-run", "--all", "--dimension=cpu", "--exclude=id=b"}, ExitOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var out, diag bytes.Buffer
			code := Run(t.Context(), append(tc.args, "--json"), Env{Home: home, Stdout: &out, Stderr: &diag})
			if code != tc.want || !json.Valid(out.Bytes()) {
				t.Fatalf("code=%d result=%s diagnostics=%s", code, &out, &diag)
			}
			if slices.Contains(tc.args, "--dry-run") {
				var doc struct {
					Operation string
					Result    bootstrap.CollectionPlan
				}
				if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc.Operation != "swtele.collect.preview" {
					t.Fatalf("wrong preview operation: %s %v", &out, err)
				}
				if code != ExitOK {
					return
				}
				rows := doc.Result.Devices
				if slices.Contains(tc.args, "--select=id=absent") {
					if rows == nil || len(rows) != 0 || doc.Result.InventorySize != 2 || doc.Result.EmptyReason != "no_match" {
						t.Fatalf("empty selection: %s", &out)
					}
					return
				}
				if doc.Result.InventorySize != 2 || len(rows) != 1 || rows[0].Device.ID != "a" || len(rows[0].ConfigCommands) != 0 || !slices.Equal(rows[0].Commands, []string{"display cpu-usage"}) || len(doc.Result.Sources) != 0 {
					t.Fatalf("unexpected preview: %s", &out)
				}
			}
		})
	}
	t.Cleanup(func() {
		if _, err := os.Stat((nboot.Env{Home: home, App: "swtele"}).ToolDir("")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("preview initialized data: %v", err)
		}
	})
}
