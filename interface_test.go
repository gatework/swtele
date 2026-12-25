package swtele_test

import (
	"encoding/json"
	"testing"

	"github.com/gatework/swtele"
)

func TestSwitchport_VLANJSON(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, wire string
	}{
		{"unobserved", `{}`},
		{"explicitly empty", `{"allowed":"","untagged":""}`},
		{"trunk with native VLAN", `{"allowed":"1,10-14","untagged":"1"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var port swtele.Switchport
			if err := json.Unmarshal([]byte(tc.wire), &port); err != nil {
				t.Fatal(err)
			}
			got, err := json.Marshal(port)
			if err != nil || string(got) != tc.wire {
				t.Fatalf("round trip %s: got %s, %v", tc.wire, got, err)
			}
		})
	}
}
