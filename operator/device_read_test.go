package operator

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPublicPortProjection(t *testing.T) {
	t.Parallel()
	devices, err := projectDevices(json.RawMessage(`[{"interfaces":[{"name":"198.51.100.1"},{"name":"198.51.100.1/24"},{"name":"1/1"}]}]`))
	if err != nil || len(devices) != 1 || len(devices[0].Interfaces) != 1 || devices[0].Interfaces[0].Name != "1/1" {
		t.Fatalf("numeric interface names: %+v %v", devices, err)
	}
	rows, err := projectPorts(json.RawMessage(`[
		{"port":"198.51.100.1","role":"PRIVATE","aggregate":"PRIVATE","admin":"PRIVATE","oper":"PRIVATE",
		 "observations":[{"coverage":"complete","mgmt":"198.51.100.1","port":"PRIVATE"}],
		 "switching":{"mode":"PRIVATE","description":"PRIVATE"}},
		{"port":"Eth1/7","aggregate":"Po3","role":"edge","crc":0,"switching":{"mode":"trunk","pvid":20}}
	]`))
	if err != nil || len(rows) != 2 {
		t.Fatal(rows, err)
	}
	checkPublicProjection(t, rows)
	p := rows[1]
	if p.Port != "Eth1/7" || p.Aggregate != "Po3" || p.CRC == nil || *p.CRC != 0 || p.Switching == nil || p.Switching.PVID.Or(0) != 20 || p.Switching.Mode != "trunk" {
		t.Fatalf("lost structured evidence: %+v", p)
	}
}

func TestPublicConfigHistory(t *testing.T) {
	t.Parallel()
	const rows = `[
		{"kind":"vlan","before":"PRIVATE","after":"PRIVATE","device":"PRIVATE","device_id":"PRIVATE","mgmt":"198.51.100.1","key":"12"},
		{"kind":"port_description","before":"PRIVATE","after":"PRIVATE","mgmt":"198.51.100.1","key":"198.51.100.1"}
	]`
	for op, raw := range map[string]string{
		"swtele.ledger.diff":    `{"changes":` + rows + `,"not_comparable":[{"kind":"vlan","mgmt":"198.51.100.1"}]}`,
		"swtele.ledger.changes": rows,
	} {
		out, err := projectChanges(json.RawMessage(raw), op)
		if err != nil {
			t.Fatal(err)
		}
		s := checkPublicProjection(t, out)
		if strings.Count(s, `"redacted":true`) != 2 || !strings.Contains(s, `"key":"12"`) {
			t.Fatalf("%s dropped change evidence: %s", op, s)
		}
	}
}

func checkPublicProjection(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if strings.Contains(s, "PRIVATE") || strings.Contains(s, "198.51.100.") {
		t.Fatalf("private data in projected result: %s", s)
	}
	return s
}
