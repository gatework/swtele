package cli_test

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/gatework/swtele/internal/cli"
)

func TestOperatorContract(t *testing.T) {
	for _, tc := range []struct {
		args      []string
		code      int
		operation string
	}{
		{[]string{"import", "DIR"}, 2, ""},
		{[]string{"rebuild"}, 2, ""},
		{[]string{"diff"}, 2, ""},
		{[]string{"batches"}, 2, ""},
		{[]string{"ledger", "import", "DIR"}, 2, ""},
		{[]string{"ledger", "rebuild"}, 2, ""},
		{[]string{"--config", "settings.yml", "ledger", "list"}, 2, ""},
		{[]string{"--workers", "2", "ledger", "list"}, 2, ""},
		{[]string{"health", "--refresh"}, 2, ""},
		{[]string{"health", "--max-age", "1h"}, 2, ""},
		{[]string{"risk", "--snapshot", "ID"}, 2, ""},
		{[]string{"ledger", "build"}, 2, ""},
		{[]string{"settings", "misspelled"}, 2, ""},
		{[]string{"--format", "json", "settings", "validate"}, 0, "swtele.settings.validate"},
		{[]string{"settings", "validate", "--format", "text", "--json"}, 2, "swtele.settings.validate"},
		{[]string{"--json", "watch", "--all", "--once"}, 1, "swtele.watch"},
	} {
		var out, diag bytes.Buffer
		code := cli.Run(t.Context(), append([]string{"--no-settings"}, tc.args...), cli.Env{Stdout: &out, Stderr: &diag, Home: t.TempDir()})
		if code != tc.code {
			t.Fatalf("%v: exit %d, want %d: %s", tc.args, code, tc.code, &diag)
		}
		if tc.operation == "" {
			if out.Len() != 0 || diag.Len() == 0 {
				t.Fatalf("%v: stdout %q stderr %q", tc.args, &out, &diag)
			}
			continue
		}
		var doc struct {
			Schema, Operation string
			ResultVersion     int `json:"result_version"`
			Result            json.RawMessage
		}
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc.Schema != "gatework.operation.v2" || doc.Operation != tc.operation || doc.ResultVersion != 1 || len(doc.Result) == 0 {
			t.Fatalf("%v: %s (%v)", tc.args, &out, err)
		}
	}
}

func TestListValidationKeepsSelectedResultContract(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		args      []string
		operation string
		version   int
	}{
		{[]string{"devices"}, "swtele.devices", 2},
		{[]string{"route"}, "swtele.route", 2},
		{[]string{"topology", "peers"}, "swtele.topology.peers", 2},
		{[]string{"assets", "software"}, "swtele.assets.software", 2},
		{[]string{"assets", "software", "--detail"}, "swtele.assets.software.detail", 1},
		{[]string{"risk"}, "swtele.risk", 2},
		{[]string{"risk", "--rule", "health."}, "swtele.risk", 1},
		{[]string{"flap", "--detail=false"}, "swtele.flap", 2},
		{[]string{"health"}, "swtele.health", 1},
	} {
		var out, diag bytes.Buffer
		args := append([]string{"--no-settings", "--json"}, tc.args...)
		code := cli.Run(t.Context(), append(args, "--limit=not-a-number"), cli.Env{Stdout: &out, Stderr: &diag, Home: t.TempDir()})
		var doc struct {
			Schema, Operation, Status string
			ResultVersion             int    `json:"result_version"`
			Request                   string `json:"request_id"`
		}
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil || code != cli.ExitUsage || doc.Schema != "gatework.operation.v2" || doc.Operation != tc.operation ||
			doc.ResultVersion != tc.version || doc.Request == "" || doc.Status != "invalid" {
			t.Errorf("%v exit=%d got=%+v err=%v", tc.args, code, doc, err)
		}
	}
}
