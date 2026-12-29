package cli_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/gatework/swtele/internal/cli"
)

func TestManagedOperatorSettingsScope(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "gatework.yml"), []byte("layout_version: 4\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GATEWORK_HOME", root)
	t.Setenv("GATEWORK_ENVIRONMENT", "other")
	t.Setenv("SWTELE_CONFIG", "")
	dir := filepath.Join(root, "environments", "lab", "config")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "environment.yml"), []byte("freshness: {runtime: 10m}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "swtele.yml"), []byte("{}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, bound := range []bool{false, true} {
		var out, diag bytes.Buffer
		args := []string{"settings", "show", "--json"}
		var code int
		if bound {
			code = cli.RunOperatorEnvironment(t.Context(), "lab", args, &out, &diag)
		} else {
			code = cli.RunOperation(t.Context(), append(args, "--environment=lab"), &out, &diag)
		}
		var doc struct {
			Result struct{ Environment, Path string }
		}
		if json.Unmarshal(out.Bytes(), &doc) != nil || code != 0 || doc.Result.Environment != "lab" || doc.Result.Path != filepath.Join(dir, "swtele.yml") {
			t.Fatalf("bound %v, code %d: %s %s", bound, code, &out, &diag)
		}
	}
	if os.Getenv("GATEWORK_ENVIRONMENT") != "other" {
		t.Fatal("operator changed process environment")
	}
}
