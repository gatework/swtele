package workflow

import "slices"

// MaintenanceAction returns a scoped read for both CLI and linked callers.
// The next read must authorize the device again. Never forward a human target,
// a local command, or a collection switch to another client.
func (r *ExposureReport) MaintenanceAction(input map[string]any, nextOffset int) Action {
	args := map[string]any{"batch": r.Batch, "device-key": r.DeviceKey}
	if env, ok := input["environment"].(string); ok && env != "" {
		args["environment"] = env
	}
	m := r.Maintenance
	// Keep the pinned device, but drop the unverified port and all
	// simulation filters. The general port list cannot bind a device key.
	switch {
	case m != nil && len(m.MemberScenarios) == 0 && slices.Contains(m.Gaps, "members_unverified"):
		return Action{Operation: "swtele.redundancy", Arguments: args}
	case m != nil && slices.Contains(m.Gaps, "port_unavailable"):
		return Action{Operation: "swtele.dependencies", Arguments: args}
	}
	if r.Port != "" {
		args["port"] = r.Port
	}
	detail := input["detail"] == true
	scenario := input["each-member"] == true
	act := Action{Operation: "swtele.impact", Arguments: args}
	switch {
	case nextOffset > 0 && (detail || scenario):
		args["offset"] = nextOffset
		if scenario {
			args["each-member"] = true
		}
	case scenario && m != nil && len(m.MemberScenarios) > 0:
		args["port"] = m.MemberScenarios[0].Port
	case !scenario && !detail:
		if offset, ok := input["offset"]; ok {
			args["offset"] = offset
		}
	case m != nil && m.RecheckBatch != "" && m.Compare == "":
		args["batch"], args["compare"] = m.RecheckBatch, r.Batch
		if scenario {
			args["each-member"] = true
		}
	default:
		act.Operation = "swtele.redundancy"
		return act
	}
	args["maintenance"], args["detail"] = true, true
	for _, name := range []string{"vlan", "limit", "compare"} {
		if v, ok := input[name]; ok {
			args[name] = v
		}
	}
	return act
}

// RecheckBatch is only a candidate. Identity, evidence freshness and sample
// advancement are checked when opening and comparing the independent batches.
func (v *View) RecheckBatch() string {
	if v.latestAtOpen != v.Ledger.Batch {
		return v.latestAtOpen
	}
	return ""
}
