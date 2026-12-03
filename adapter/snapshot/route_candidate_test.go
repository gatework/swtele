package snapshot

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestForwardingImportRequiresAnUnambiguousCandidateState(t *testing.T) {
	t.Parallel()
	const candidate = `"candidate":true`
	tests := []struct {
		name, state, other string
		valid              bool
	}{
		{"candidate", candidate, "", true},
		{"candidate with RIB", candidate, `"selected":true`, true},
		{"candidate with FIB", `"installed":true`, candidate, true},
		{"absent state", "", "", false},
		{"false candidate alone", `"candidate":false`, "", false},
		{"selected candidate", candidate + `,"selected":true`, "", false},
		{"unselected candidate", candidate + `,"selected":false`, "", false},
		{"installed candidate", candidate + `,"installed":true`, "", false},
		{"uninstalled candidate", candidate + `,"installed":false`, "", false},
		{"explicit RIB and FIB mixed", `"selected":true`, `"installed":false`, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			entry := func(s string) string {
				if s != "" {
					s += ","
				}
				return fmt.Sprintf(`{%s"prefix":"203.0.113.0/24","protocol":"ospf","next_hops":[{"action":"via","interface":"Ethernet1/1","address":"192.0.2.2","preference":110,"metric":5}]}`, s)
			}
			rows := entry(tc.state)
			if tc.other != "" {
				rows += "," + entry(tc.other)
			}
			data := fmt.Sprintf(`{"192.0.2.1":[{"vrf":"blue","family":"ipv4","observed_at":"2026-11-24T00:00:00Z","coverage":"complete","entries":[%s]}]}`, rows)
			path := filepath.Join(t.TempDir(), "routes.json")
			if err := os.WriteFile(path, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			got, err := ReadForwarding(t.Context(), path)
			if (err == nil) != tc.valid || tc.valid && len(got) != 1 {
				t.Fatalf("valid=%v, got %d devices, error=%v", tc.valid, len(got), err)
			}
		})
	}
}
