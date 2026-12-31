package command

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Exercise real startup in a subprocess: preflight must agree with the resolved
// command, even with no project. Help never initializes the project directory.
func TestEntryPreflightAndHelp(t *testing.T) {
	if mode := os.Getenv("SWTELE_TEST_ENTRY"); mode != "" {
		args := os.Args[3:]
		if mode == "suite" {
			os.Exit(MainSuite(args))
		}
		os.Exit(Main(args))
	}
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		mode string
		args []string
		code int
		want string
	}{
		{"native", nil, 2, "netops settings init"},
		{"suite", []string{"--environment", "lab"}, 2, "netops settings init --environment lab"},
		{"suite", []string{"--json"}, 2, `"operation":"swtele.duty"`},
		{"native", []string{"edge", "--json"}, 2, `"operation":"swtele.diagnose"`},
		{"native", []string{"192.0.2.10", "--help"}, 0, "swtele diagnose <IP|MAC|设备>"},
		{"suite", []string{"edge", "GE1/0/1", "--help"}, 0, "netops swtele port [设备"},
		{"suite", []string{"--help"}, 0, "netops swtele edge01 GE1/0/1"},
		{"suite", []string{"diag", "--help", "--json"}, 0, `"usage":"netops swtele diagnose`},
	} {
		home := t.TempDir()
		cmd := exec.CommandContext(t.Context(), bin, append([]string{"-test.run=^TestEntryPreflightAndHelp$", "--"}, tc.args...)...)
		cmd.Dir = home
		cmd.Env = []string{"HOME=" + home, "GATEWORK_HOME=" + filepath.Join(home, ".gatework"), "SWTELE_TEST_ENTRY=" + tc.mode, "GOMAXPROCS=2"}
		data, err := cmd.CombinedOutput()
		exit := 0
		if err != nil {
			e, ok := errors.AsType[*exec.ExitError](err)
			if !ok {
				t.Fatal(err)
			}
			exit = e.ExitCode()
		}
		if exit != tc.code || !strings.Contains(string(data), tc.want) {
			t.Fatalf("%s %v: exit %d, want %d and %q: %s", tc.mode, tc.args, exit, tc.code, tc.want, data)
		}
		if entries, err := os.ReadDir(home); err != nil || len(entries) > 0 {
			t.Fatalf("startup created files: %v %v", entries, err)
		}
	}
}
