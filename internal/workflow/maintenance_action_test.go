package workflow

import "testing"

func TestMaintenanceActionMissingObject(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ port, gap, op string }{
		{"Po999", "members_unverified", "swtele.redundancy"},
		{"GE1/0/18", "port_unavailable", "swtele.dependencies"},
	} {
		scope := NetworkScope{Batch: "pinned", DeviceKey: "key", Port: tc.port}
		r := ExposureReport{
			NetworkScope: scope,
			Maintenance:  &MaintenanceReport{Gaps: []string{tc.gap}, RecheckBatch: "other"},
		}
		input := map[string]any{"environment": "lab", "each-member": tc.port == "Po999", "target": "LAB-EDGE",
			"detail": true, "maintenance": true, "compare": "prior", "vlan": 10, "offset": 2, "limit": 1}
		a := r.MaintenanceAction(input, 0)
		if a.Operation != tc.op || len(a.Arguments) != 3 || a.Arguments["batch"] != "pinned" ||
			a.Arguments["device-key"] != "key" || a.Arguments["environment"] != "lab" {
			t.Errorf("invalid scope for %s: %+v", tc.port, a)
		}
	}
}
