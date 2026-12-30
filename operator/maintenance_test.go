package operator

import (
	"encoding/json"
	"testing"
)

func TestMaintenancePageAction(t *testing.T) {
	t.Parallel()
	doc := fields{
		"result":   json.RawMessage(`{"batch":"pinned","device_key":"root","port":"Po1"}`),
		"evidence": map[string]json.RawMessage{"page": json.RawMessage(`{"next_offset":4}`)},
	}
	args := fields{"environment": "lab", "detail": true, "offset": 2, "limit": 2, "vlan": 10, "compare": "previous", "target": "private"}
	if err := maintenanceAction(doc, args); err != nil {
		t.Fatal(err)
	}
	next := doc["next_actions"].([]fields)
	if len(next) != 1 || next[0]["operation"] != "swtele.impact" {
		t.Fatal(next)
	}
	params := next[0]["arguments"].(fields)
	if params["environment"] != "lab" || params["offset"] != 4 || params["limit"] != 2 || params["vlan"] != 10 || params["compare"] != "previous" || params["target"] != nil || params["device-key"] != "root" || params["batch"] != "pinned" || params["detail"] != true {
		t.Fatal(params)
	}
	delete(args, "environment")
	delete(doc, "evidence")
	if err := maintenanceAction(doc, args); err != nil || doc["next_actions"].([]fields)[0]["operation"] != "swtele.redundancy" {
		t.Fatal(err, doc)
	}
	if _, ok := doc["next_actions"].([]fields)[0]["arguments"].(fields)["environment"]; ok {
		t.Fatal("unexpected environment for a managed action")
	}
}
