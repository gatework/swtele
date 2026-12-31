package operator

import (
	"encoding/json"

	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/swtele/internal/workflow"
)

// Carry the exact public object and observation, and only an environment
// supplied by the original caller. The receiving operation revalidates authorization.
func maintenanceAction(doc, input fields) error {
	raw, ok := doc["result"].(json.RawMessage)
	if !ok || len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var r workflow.ExposureReport
	if json.Unmarshal(raw, &r) != nil {
		return op.ErrResult
	}
	if r.Batch != "" && len(r.Candidates) > 0 && input["target"] != nil && input["device-key"] == nil {
		var actions []fields
		for _, c := range r.Candidates {
			args := fields{"device-key": c.DeviceKey, "batch": r.Batch}
			for _, key := range []string{"environment", "port", "maintenance", "each-member", "detail", "depth", "vlan", "compare", "limit"} {
				if v, ok := input[key]; ok {
					args[key] = v
				}
			}
			actions = append(actions, fields{"operation": "swtele.impact", "arguments": args})
		}
		doc["next_actions"] = actions
		return nil
	}
	if r.DeviceKey == "" || r.Batch == "" || r.Maintenance == nil && input["maintenance"] != true {
		return nil
	}
	var page struct {
		NextOffset int `json:"next_offset"`
	}
	if data, ok := doc["evidence"].(map[string]json.RawMessage); ok && len(data["page"]) > 0 {
		if json.Unmarshal(data["page"], &page) != nil {
			return op.ErrResult
		}
	}
	next := r.MaintenanceAction(input, page.NextOffset)
	doc["next_actions"] = []fields{{"operation": next.Operation, "arguments": next.Arguments}}
	return nil
}
