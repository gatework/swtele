package cli_test

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/gatework/swtele/internal/cli"
)

func TestOperatorContract(t *testing.T) {
	for _, tc := range []struct {
		args   []string
		code   int
		schema string
	}{
		{[]string{"settings", "misspelled"}, 2, ""},
		{[]string{"--format", "json", "settings", "validate"}, 0, "settings.validate.v1"},
		{[]string{"settings", "validate", "--format", "text", "--json"}, 2, ""},
		{[]string{"--json", "watch", "--once"}, 1, "swtele.watch.v1"},
	} {
		var out, diag bytes.Buffer
		code := cli.Run(t.Context(), append([]string{"--no-settings"}, tc.args...), cli.Env{Stdout: &out, Stderr: &diag, Home: t.TempDir()})
		if code != tc.code {
			t.Fatalf("%v: exit %d, want %d: %s", tc.args, code, tc.code, &diag)
		}
		if tc.schema == "" {
			if out.Len() != 0 || diag.Len() == 0 {
				t.Fatalf("%v: stdout %q stderr %q", tc.args, &out, &diag)
			}
			continue
		}
		var doc struct {
			Schema string
			Result json.RawMessage
		}
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc.Schema != tc.schema || len(doc.Result) == 0 {
			t.Fatalf("%v: %s (%v)", tc.args, &out, err)
		}
	}
}
