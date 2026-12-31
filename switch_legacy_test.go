package swtele_test

import (
	"encoding/json"
	"testing"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
)

// Freeze the v0.31.0 wire representation of a measured switch. Unreported
// fields must not introduce nulls or new keys on re-encoding stored facts.
func TestLegacySwitchObservationBytes(t *testing.T) {
	t.Parallel()
	const legacy = `{"identity":{"id":"s1","mgmt":"192.0.2.1"},"observed":"2026-01-01T00:00:00Z","coverage":{},"system":{},` +
		`"interfaces":[{"name":"GE1/0/1","switching":{"mode":"trunk","pvid":1,"allowed":"10,20","untagged":"10"}}],` +
		`"aggregates":[{"name":"BAGG1","mode":"lacp","min_links":1,"members":[{"port":"GE1/0/1","selected":true,"flags":"CDEF","partner_port":"9"}]}],` +
		`"l2":{"stp":{"enabled":true,"ports":[{"port":"GE1/0/1","down":true}]}},"l3":{}}`
	var d swtele.Device
	if err := json.Unmarshal([]byte(legacy), &d); err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(&d)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != legacy || evidence.DigestOf(got) != evidence.DigestString(legacy) {
		t.Fatalf("legacy switch observation changed: %s", got)
	}
}
