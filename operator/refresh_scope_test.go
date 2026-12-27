package operator_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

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
		"environments/lab.yml": "inventory: devices.yml\n",
		"devices.yml":          "devices:\n  - {id: leaf, mgmt: 127.0.0.1, platform: cisco_nxos, site: hq}\n  - {id: spine, mgmt: 127.0.0.2, platform: cisco_nxos, site: hq}\n",
	} {
		if err := os.WriteFile(filepath.Join(config, file), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	task := find(t, operator.OperationsForEnvironment("lab", t.TempDir()), "refresh")
	ops, err := netop.NewRegistry([]netop.Operation{task})
	if err != nil {
		t.Fatal(err)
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
