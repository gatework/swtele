package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/term"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/check"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/metrics"
)

func TestMachineDiagnosticsAndSettings(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	file := filepath.Join(home, "swtele.yml")
	if err := os.WriteFile(file, []byte("data_dir: ledger-root\n"), 0600); err != nil {
		t.Fatal(err)
	}
	run := func(code int, args ...string) map[string]any {
		t.Helper()
		var out, diag bytes.Buffer
		args = append([]string{"--settings", file, "--json"}, args...)
		got := Run(t.Context(), args, Env{Home: home, Stdout: &out, Stderr: &diag})
		var doc map[string]any
		if got != code || json.Unmarshal(out.Bytes(), &doc) != nil {
			t.Fatalf("%v: exit %d, stdout=%q stderr=%q", args, got, &out, &diag)
		}
		if diag.Len() > 0 && !json.Valid(diag.Bytes()) {
			t.Fatalf("non-JSON diagnostics: %q", &diag)
		}
		return doc
	}
	for _, args := range [][]string{{"--help"}, {"help", "devices"}, {"devices", "--help"}, {"settings", "show", "--help"}} {
		if doc := run(0, args...); doc["operation"] != "swtele.help" || doc["result_version"] != float64(1) {
			t.Fatalf("bad schema: %v", doc)
		}
	}
	doc := run(0, "settings", "show")
	info := doc["result"].(map[string]any)
	if info["tool_dir_source"] != "settings.data_dir" || !strings.HasPrefix(info["tool_dir"].(string), filepath.Join(home, "ledger-root")) {
		t.Fatalf("settings %v", info)
	}
	for _, cmd := range []string{"show", "validate"} {
		if doc := run(2, "settings", cmd, "--environment", "missing"); doc["status"] == "ok" {
			t.Fatal(doc)
		}
	}
	run(0, "settings", "validate", "--environment", "missing", "--syntax-only")
	run(2, "ledger", "list", "--batch", "missing")
	if _, err := os.Stat(filepath.Join(home, "ledger-root")); !os.IsNotExist(err) {
		t.Fatalf("inspection wrote data: %v", err)
	}
	if err := os.WriteFile(file, []byte("history_days: 1000000\n"), 0600); err != nil {
		t.Fatal(err)
	}
	run(2, "settings", "validate")
	for _, cause := range []error{ledger.ErrNoBatch, ledger.ErrNoDevice, ledger.ErrRebuildRequired} {
		err := publicError(friendly(cause))
		if _, ok := term.IssueOf(err); !ok || !errors.Is(err, cause) {
			t.Fatal(err)
		}
	}
}

func TestRefreshLimitsAfterSelection(t *testing.T) {
	t.Parallel()
	sel, err := device.ParseSelector("site=hq")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		selected, total int
		want            bool
	}{{1, 1, true}, {1, 2, true}, {2, 2, false}, {0, 2, false}, {50, 51, true}, {51, 100, false}} {
		if got := checkRefreshScope(sel, tc.selected, tc.total) == nil; got != tc.want {
			t.Errorf("scope %+v accepted=%v", tc, got)
		}
	}
	if checkRefreshScope(device.Selector{}, 1, 10) == nil {
		t.Fatal("empty selector accepted")
	}
}

func TestRiskPeerReadinessAndTrendBaseline(t *testing.T) {
	t.Parallel()
	q := queryPreparation{Gaps: map[string]int{}}
	q.count(devicePreparation{status: map[evidence.Dimension]evidence.Status{swtele.DimOSPF: evidence.StatusComplete, swtele.DimBGP: evidence.StatusFailed}}, requirement{dims: []evidence.Dimension{check.DimRoutingPeers}})
	if q.Ready != 1 || len(q.Gaps) != 0 {
		t.Fatal(q)
	}
	s := []metrics.Series{{Points: []metrics.Point{{At: time.Unix(1, 0)}}}}
	if !needsTrendBaseline(s, metrics.CRC, false) {
		t.Fatal("counter without baseline")
	}
	s[0].Points = append(s[0].Points, metrics.Point{At: time.Unix(2, 0)})
	if needsTrendBaseline(s, metrics.CRC, false) || !needsTrendBaseline(s, metrics.CPU, true) {
		t.Fatal("minimum sample count")
	}
}
