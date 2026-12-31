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
	args := fields{"maintenance": true, "environment": "lab", "detail": true, "offset": 2, "limit": 2, "vlan": 10, "compare": "previous", "target": "private"}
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

func TestMaintenanceCandidateActions(t *testing.T) {
	t.Parallel()
	doc := fields{"result": json.RawMessage(`{"batch":"pinned","port":"Po1","candidates":[{"device_key":"east"},{"device_key":"west"}]}`)}
	args := fields{"maintenance": true, "port": "Po1", "each-member": true, "compare": "previous", "target": "private", "offset": 2, "vlan": 10, "collect": true}
	if err := maintenanceAction(doc, args); err != nil {
		t.Fatal(err)
	}
	next := doc["next_actions"].([]fields)
	if len(next) != 2 {
		t.Fatal(next)
	}
	for i, key := range []string{"east", "west"} {
		params := next[i]["arguments"].(fields)
		if next[i]["operation"] != "swtele.impact" || params["device-key"] != key || params["batch"] != "pinned" || params["port"] != "Po1" || params["each-member"] != true || params["maintenance"] != true || params["vlan"] != 10 || params["compare"] != "previous" || len(params) != 7 {
			t.Fatal(params)
		}
	}
}

func TestMaintenanceRecheckAction(t *testing.T) {
	t.Parallel()
	doc := fields{"result": json.RawMessage(`{"batch":"older","device_key":"edge","port":"Po1","maintenance":{"recheck_batch":"newer"}}`)}
	if err := maintenanceAction(doc, fields{"maintenance": true, "detail": true, "offset": 8}); err != nil {
		t.Fatal(err)
	}
	params := doc["next_actions"].([]fields)[0]["arguments"].(fields)
	if params["compare"] != "older" || params["batch"] != "newer" || params["device-key"] != "edge" || params["offset"] != nil || params["detail"] != true {
		t.Fatal(params)
	}
}
