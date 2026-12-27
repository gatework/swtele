package cli

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestInvalidQueryBeforeAcquisition(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		args []string
	}{
		{name: "negative offset", args: []string{"devices", "--offset=-1"}},
		{name: "empty speed", args: []string{"optics", "--speed="}},
		{name: "invalid category", args: []string{"risk", "--category", "typo"}},
		{name: "empty severity", args: []string{"health", "--severity="}},
		{name: "port byte suffix", args: []string{"port", "--speed-below", "B"}},
		{name: "optics byte suffix", args: []string{"optics", "--speed", "b"}},
		{name: "not a number", args: []string{"optics", "--speed", "NaNG"}},
		{name: "infinite", args: []string{"optics", "--speed", "InfT"}},
		{name: "negative", args: []string{"port", "--speed-below=-5G"}},
		{name: "overflow", args: []string{"port", "--speed-below", "1e18T"}},
		{name: "zero", args: []string{"port", "--speed-below", "0G"}},
		{name: "age overflow", args: []string{"port", "--idle", "106752d"}},
		{name: "negative age", args: []string{"devices", "--stale-config=-1h"}},
		{name: "health", args: []string{"health", "--severity", "invalid"}},
		{name: "risk", args: []string{"risk", "--severity", "invalid"}},
		{name: "flap", args: []string{"flap", "--severity", "invalid"}},
		{name: "software without policy", args: []string{"assets", "software", "--non-compliant"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var diag bytes.Buffer
			args := append(slices.Clone(tc.args), "--collect", "--no-settings")
			env := Env{Home: t.TempDir(), Stdout: &diag, Stderr: &diag}
			code := Run(t.Context(), args, env)
			if code != ExitUsage || strings.Contains(diag.String(), "采集需要 inventory") {
				t.Fatalf("exit %d, want usage: %s", code, &diag)
			}
		})
	}
}

func TestQueryUnits(t *testing.T) {
	t.Parallel()
	if got, err := parseAge("106751d"); err != nil || got != 106751*24*time.Hour {
		t.Fatalf("age %s: %v", got, err)
	}
	if got, err := parseSpeed("2.5gb"); err != nil || got != 2_500_000_000 {
		t.Fatalf("speed %d: %v", got, err)
	}
}

func TestLiveHistoryFiltersRequireSavedBatch(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{
		{"risk", "--new"},
		{"risk", "--resolved"},
		{"endpoints", "--new-since", "1d"},
		{"endpoints", "--moved-since", "1d"},
		{"endpoints", "--moves-above", "2"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			t.Parallel()
			var diag bytes.Buffer
			env := Env{Home: t.TempDir(), Stdout: &diag, Stderr: &diag}
			code := Run(t.Context(), append(args, "--live", "--no-settings"), env)
			if code != ExitUsage || !strings.Contains(diag.String(), "已保存的批次") {
				t.Fatalf("exit %d, want history usage error: %s", code, &diag)
			}
		})
	}
}

func FuzzQueryUnits(f *testing.F) {
	for _, s := range []string{"", "b", "1Gb", "100M", "0T", "InfG", "NaNK", "-1T", "30d", "106752d", "-1h"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if speed, err := parseSpeed(s); err == nil && speed == 0 && s != "" {
			t.Errorf("accepted zero speed for %q", s)
		}
		if age, err := parseAge(s); err == nil && age < 0 {
			t.Errorf("accepted negative age for %q", s)
		}
	})
}
