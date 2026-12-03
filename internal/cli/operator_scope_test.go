package cli_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gatework/swtele/internal/cli"
)

func TestLinkedInventoryNeverSyncs(t *testing.T) {
	var requests atomic.Int32
	netdisco := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("offset") == "0" {
			fmt.Fprint(w, `[{"ip":"192.0.2.2","name":"fetched","vendor":"H3C","model":"S12508"}]`)
			return
		}
		fmt.Fprint(w, "[]")
	}))
	defer netdisco.Close()
	home := t.TempDir()
	dir := writeEnvironment(t, home, "devices: []\n")
	conf := filepath.Dir(dir)
	settings := "environment: test\nnetdisco:\n  source: http\n  allow_insecure_http: true\n  url: " + netdisco.URL + "\n"
	if err := os.WriteFile(filepath.Join(conf, "swtele.yml"), []byte(settings), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "missing.env"), []byte("ND_API_KEY=fixture\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("GATEWORK_CONFIG_HOME", conf)
	t.Setenv("GATEWORK_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("GATEWORK_ENVIRONMENT", "")
	t.Setenv("SWTELE_CONFIG", "")
	var out, diag bytes.Buffer
	env := cli.Env{Home: home, Stdout: &out, Stderr: &diag, Environ: map[string]string{"ND_API_KEY": "fixture", "GATEWORK_DATA_HOME": filepath.Join(home, "data")}}
	if code := cli.Run(t.Context(), []string{"inventory", "sync", "--json"}, env); code != 0 || requests.Load() == 0 {
		t.Fatalf("native sync: code %d, result %s, %s", code, &out, &diag)
	}
	requests.Store(0)
	out.Reset()
	code := cli.RunOperatorEnvironment(t.Context(), "test", []string{"collect", "--json", "--dry-run"}, &out, &diag)
	if code != 0 || requests.Load() != 0 || !strings.Contains(out.String(), "192.0.2.2") || strings.Contains(out.String(), "inventory_sync") {
		t.Fatalf("existing scope: code %d result %s, %s", code, &out, &diag)
	}
	for _, args := range [][]string{{"collect", "--json", "--select=id=absent"}, {"watch", "--json", "--once", "--select=id=absent"}} {
		out.Reset()
		diag.Reset()
		code := cli.RunOperatorEnvironment(t.Context(), "test", args, &out, &diag)
		if requests.Load() != 0 || code == 0 {
			t.Fatalf("%v: code %d, requests %d, result %s, %s", args, code, requests.Load(), &out, &diag)
		}
		if !strings.Contains(out.String()+diag.String(), "设备") && !strings.Contains(out.String(), "failed") {
			t.Fatalf("%v did not reach collection: %s %s", args, &out, &diag)
		}
	}

	// An absent suite profile must stay standalone even when a module
	// settings file explicitly selects another configured environment.
	out.Reset()
	code = cli.RunOperatorEnvironment(t.Context(), "", []string{"settings", "show", "--json"}, &out, &diag)
	var doc struct {
		Result struct{ Path, Environment, Inventory string }
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || code != 0 || doc.Result.Environment != "" ||
		doc.Result.Path != "" || doc.Result.Inventory != "" {
		t.Fatalf("standalone settings: code %d, %s", code, &out)
	}
}
