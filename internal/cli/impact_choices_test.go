package cli

import (
	"bytes"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestMoreChoicesRepeatExactQuery(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	a, b := counterSwitch(time.Unix(200, 0), 1), counterSwitch(time.Unix(200, 0), 2)
	b.Identity.Mgmt = netip.MustParseAddr("192.0.2.2")
	batch := l.save(t, b, a)
	for _, tc := range []struct {
		name       string
		args, keep []string
	}{
		{"maintenance", []string{"maintenance", "edge", "Po1", "--each-member", "--vlan", "10"}, []string{"--vlan=10", "--each-member=true"}},
		{"impact", []string{"impact", "edge", "--depth", "2"}, []string{"--depth=2"}},
		{"port", []string{"edge", "GE1/0/1", "--detail", "--status", "up"}, []string{"--detail", "--status=up"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			args := slices.Concat(tc.args, []string{"--limit", "1", "--offline"})
			body := diagnosticCLI(t, l.home, ExitError, args...)
			_, more, ok := strings.Cut(body, "更多候选 swtele ")
			if !ok || !strings.Contains(more, "--batch "+batch) || !strings.Contains(more, "--offline") || strings.Contains(more, "--device-key") || !strings.Contains(more, "--offset 1") || !strings.Contains(more, "--limit=1") {
				t.Fatal(body)
			}
			for _, piece := range tc.keep {
				if !strings.Contains(more, piece) {
					t.Fatal(more)
				}
			}
			page := diagnosticCLI(t, l.home, ExitError, strings.Fields(more)...)
			if !strings.Contains(page, "192.0.2.2") || strings.Contains(page, "192.0.2.1") || strings.Contains(page, "更多候选") || strings.Contains(page, "--offset") {
				t.Fatal(page)
			}
		})
	}
}

func TestNetworkPartialExitMatchesJSON(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	batch := l.save(t, counterSwitch(time.Unix(200, 0), 1))
	for _, op := range []string{"dependencies", "redundancy"} {
		args := []string{op, "edge", "--batch", batch}
		var result struct{ Gaps []string }
		l.run(t, ExitError, &result, args...)
		if len(result.Gaps) == 0 {
			t.Fatal(op)
		}
		var stdout, stderr bytes.Buffer
		code := Run(t.Context(), args, Env{Home: l.home, Stdout: &stdout, Stderr: &stderr})
		if code != ExitError || !strings.Contains(stdout.String(), "证据不足") || stderr.Len() != 0 {
			t.Fatalf("%s exit %d: %s %s", op, code, stdout.String(), stderr.String())
		}
	}
}
