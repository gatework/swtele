package operator

import (
	"encoding/json"

	op "github.com/gatework/netops/v2/operator"
)

// Carry the exact public object and observation, and only an environment
// supplied by the original caller. The receiving operation revalidates authorization.
func maintenanceAction(doc, input fields) error {
	raw, ok := doc["result"].(json.RawMessage)
	if !ok || len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var r struct {
		Batch string `json:"batch"`
		Key   string `json:"device_key"`
		Port  string `json:"port"`
	}
	if json.Unmarshal(raw, &r) != nil {
		return op.ErrResult
	}
	if r.Key == "" || r.Batch == "" {
		return nil
	}
	args := fields{"device-key": r.Key, "batch": r.Batch}
	if env, ok := input["environment"].(string); ok && env != "" {
		args["environment"] = env
	}
	if r.Port != "" {
		args["port"] = r.Port
	}
	next := "swtele.redundancy"
	var page struct {
		NextOffset int `json:"next_offset"`
	}
	if data, ok := doc["evidence"].(map[string]json.RawMessage); ok && len(data["page"]) > 0 {
		if json.Unmarshal(data["page"], &page) != nil {
			return op.ErrResult
		}
	}
	detail := input["detail"] == true
	if !detail || page.NextOffset > 0 {
		next = "swtele.impact"
		args["maintenance"], args["detail"] = true, true
		for _, name := range []string{"vlan", "compare", "offset", "limit"} {
			if v, ok := input[name]; ok {
				args[name] = v
			}
		}
		if detail {
			args["offset"] = page.NextOffset
		}
	}
	doc["next_actions"] = []fields{{"operation": next, "arguments": args}}
	return nil
}
