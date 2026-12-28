package operator_test

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/gatework/netops/v2/collection"
	netop "github.com/gatework/netops/v2/operator"
	"github.com/gatework/swtele/operator"
)

func TestRefreshRejectsExpandedFleet(t *testing.T) {
	home, config := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("GATEWORK_CONFIG_HOME", config)
	t.Setenv("GATEWORK_DATA_HOME", filepath.Join(home, "data"))
	if err := os.MkdirAll(filepath.Join(config, "environments"), 0700); err != nil {
		t.Fatal(err)
	}
	for file, body := range map[string]string{
		"environments/lab.yml":     "inventory: devices.yml\n",
		"environments/devices.yml": "devices:\n  - {id: leaf, mgmt: 127.0.0.1, platform: cisco_nxos, site: hq}\n  - {id: spine, mgmt: 127.0.0.2, platform: cisco_nxos, site: hq}\n",
	} {
		if err := os.WriteFile(filepath.Join(config, file), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	items := operator.OperationsForEnvironment("lab", t.TempDir())
	task := find(t, items, "refresh")
	preview := find(t, items, "collect.preview")
	ops, err := netop.NewRegistry([]netop.Operation{task, preview})
	if err != nil {
		t.Fatal(err)
	}
	// Preview both the default profile and an explicit capability against
	// the same frozen inventory. This environment has no credentials.
	for _, selection := range []string{"id=leaf", "site=hq"} {
		for _, scoped := range []bool{false, true} {
			in := map[string]any{"select": []string{selection}, "native-only": true}
			if scoped {
				in["dimension"] = []string{"cpu"}
			}
			doc, err := ops.Call(t.Context(), preview.ID, in, nil)
			if err != nil || doc["status"] != "ok" {
				t.Fatalf("preview %v: %v, %v", in, doc, err)
			}
			plan, err := collection.DecodePreview(doc)
			if err != nil {
				t.Fatalf("decode preview %v: %v", in, err)
			}
			want := 1
			if selection == "site=hq" {
				want = 2
			}
			wantDims := []string{"all"}
			if scoped {
				wantDims = []string{"cpu"}
			}
			if plan.InventorySize != 2 || len(plan.Targets) != want || plan.Targets[0].ID != "leaf" || !slices.Equal(plan.Dimensions, wantDims) {
				t.Fatalf("wrong preview %v: %+v", in, plan)
			}
		}
	}
	if _, err := os.Stat(filepath.Join(home, "data")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only preview wrote data: %v", err)
	}
	args := map[string]any{"select": []string{"site=hq"}}
	if _, err := ops.Call(t.Context(), task.ID, args, nil); !errors.Is(err, netop.ErrDenied) {
		t.Fatalf("ungranted refresh: %v", err)
	}
	// Even a granted, syntactically valid selection may expand to the entire fleet.
	if doc, err := ops.Call(t.Context(), task.ID, args, netop.Grants{"collect": true}); !errors.Is(err, netop.ErrArguments) {
		t.Fatalf("fleet refresh: %v, %v", doc, err)
	}
}
