package cli

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	ncli "github.com/gatework/netops/cli"
)

func TestCollectionWorkerFlags(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	settings := filepath.Join(home, "test.yml")
	if err := os.WriteFile(settings, []byte("parallel: 3\ninventory: inventory.yml\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "inventory.yml"), []byte("devices: [{mgmt: 192.0.2.1, platform: h3c}]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	source := refreshInputs(t, time.Now()).source
	var diag bytes.Buffer
	env := Env{Home: home, Stdout: io.Discard, Stderr: &diag, Now: time.Now}
	if code := Run(t.Context(), []string{"--settings", settings, "ledger", "import", source.Name()}, env); code != ExitOK {
		t.Fatalf("import: %d %s", code, diag.String())
	}
	for _, tc := range []struct {
		args []string
		want int
	}{
		{[]string{"collect"}, 3},
		{[]string{"collect", "--parallel", "2"}, 2},
		{[]string{"--parallel", "4", "health", "192.0.2.1", "--collect"}, 4},
		{[]string{"collect", "--parallel=-1"}, 0},
		{[]string{"health", "192.0.2.1", "--collect", "--parallel", "0"}, 0},
	} {
		a := &app{env: env}
		cmd := a.root()
		a.invocation = ncli.Configure(cmd)
		cmd.SetArgs(append([]string{"--settings", settings, "--quiet"}, tc.args...))
		cmd.SetOut(io.Discard)
		cmd.SetErr(&diag)
		err := cmd.ExecuteContext(t.Context())
		if tc.want == 0 {
			if !errors.Is(err, ncli.ErrUsage) || !strings.Contains(err.Error(), "--parallel") || a.res != nil {
				t.Errorf("invalid %v: loaded settings=%t, error=%v", tc.args, a.res != nil, err)
			}
			continue
		}
		// Missing fixture credentials stop the actual collection before any dial.
		if err == nil || !strings.Contains(err.Error(), "缺少设备凭据") || a.res == nil || a.res.Config.Workers != tc.want {
			t.Fatalf("%v: wanted %d workers at collector setup, error=%v", tc.args, tc.want, err)
		}
	}
}
