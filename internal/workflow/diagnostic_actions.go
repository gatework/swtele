package workflow

import (
	"maps"
	"slices"
	"strings"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/diagnosis"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/metrics"
)

// DiagnosticStep describes one fixed follow-up before rendering for a terminal
// or a linked operation. Hypotheses records which conclusions it can verify.
type DiagnosticStep struct {
	Operation, Target, To, Batch, Port, Metric, Compare, DeviceKey string
	Hypotheses                                                     []int
}

type diagnosticSequence []DiagnosticStep

// Multiple causes may warrant the same read. Keep the first position in the
// list and let each hypothesis reference the action that actually ran there.
func (seq *diagnosticSequence) add(index int, step DiagnosticStep) {
	for j := range *seq {
		old := &(*seq)[j]
		if old.Operation == step.Operation && old.Target == step.Target && old.Port == step.Port &&
			old.Metric == step.Metric && old.Batch == step.Batch && old.Compare == step.Compare && old.To == step.To {
			if index >= 0 && !slices.Contains(old.Hypotheses, index) {
				old.Hypotheses = append(old.Hypotheses, index)
			}
			return
		}
	}
	if index >= 0 {
		step.Hypotheses = []int{index}
	}
	*seq = append(*seq, step)
}

// DiagnosticSteps generates read-only follow-ups for the original scope.
// Compute the list from the full report before paging. Each metric and
// topology query stays on the subject that supplied its own evidence.
func DiagnosticSteps(req diagnosis.Request, target, batch, previous string, locations []DiagnosticEnd, report diagnosis.Report, filtered bool) []DiagnosticStep {
	var seq diagnosticSequence
	if !req.Device {
		seq.endpoints(target, req.To, batch, locations, filtered)
	}
	if p, ok := report.PrimarySubject(); ok {
		seq.detail(-1, p.Mgmt, p.Port, batch)
	}
	for i, h := range report.Hypotheses {
		ref := h.SupportRef
		if ref.Mgmt == "" {
			continue
		}
		seq.detail(i, ref.Mgmt, ref.Port, batch)
		seq.measurements(i, ref, batch, previous, filtered)
		if !filtered && strings.HasPrefix(string(ref.Rule), "config.") {
			seq.config(i, ref.Mgmt, ref.Port, batch, previous)
		}
		if strings.HasPrefix(string(ref.Rule), "routing.") {
			seq.add(i, DiagnosticStep{Operation: "topology.peers", Target: ref.Mgmt, Batch: batch})
		}
		if !filtered {
			for _, op := range topologyChecks(h) {
				seq.add(i, DiagnosticStep{Operation: op, Target: ref.Mgmt, Port: ref.Port, Batch: batch})
			}
		}
	}
	if p, ok := report.PrimarySubject(); ok && !filtered {
		seq.config(-1, p.Mgmt, p.Port, batch, previous)
	}
	return seq
}

func (seq *diagnosticSequence) endpoints(target, to, batch string, locations []DiagnosticEnd, filtered bool) {
	at := batch
	if len(locations) > 0 {
		end := locations[0]
		at = end.Batch
		// The location has already been shown. Lead with the verified
		// access port only for a single endpoint in this publication.
		if p := end.Attachment; to == "" && len(locations) == 1 && at == batch && end.Confidence == locate.Exact &&
			p != nil && p.Mgmt != "" && swtele.ValidPortName(p.Port) {
			seq.detail(-1, p.Mgmt, p.Port, batch)
		}
	}
	if to != "" && len(locations) > 1 && at != locations[1].Batch {
		seq.add(-1, DiagnosticStep{Operation: "locate", Batch: at, Target: target})
		seq.add(-1, DiagnosticStep{Operation: "locate", Batch: locations[1].Batch, Target: to})
		return
	}
	seq.add(-1, DiagnosticStep{Operation: "locate", Batch: at, Target: target, To: to})
	if to != "" && !filtered && at == batch {
		seq.add(-1, DiagnosticStep{Operation: "path", Batch: batch, Target: target, To: to})
	}
}

func (seq *diagnosticSequence) detail(index int, mgmt, port, batch string) {
	op := "device"
	if port != "" {
		op = "port"
	}
	seq.add(index, DiagnosticStep{Operation: op, Target: mgmt, Port: port, Batch: batch})
}

func (seq *diagnosticSequence) measurements(index int, ref diagnosis.EvidenceRef, batch, previous string, filtered bool) {
	for _, metric := range ref.Metrics {
		if MeasurementDimension(metric) == "" || MeasurementNeedsPort(metric) != (ref.Port != "") {
			continue
		}
		next := DiagnosticStep{Operation: "trend", Target: ref.Mgmt, Batch: batch, Port: ref.Port, Metric: metric}
		if _, err := metrics.ParseMetric(metric); err == nil {
			seq.add(index, next)
		}
		if filtered {
			continue // Exact-object queries cannot represent additional selectors.
		}
		next.Operation = "measurement"
		if ref.Rule == "counters.error_growth" || ref.Rule == "counters.discard_growth" {
			next.Compare = previous
		}
		seq.add(index, next)
	}
}

func topologyChecks(h diagnosis.Hypothesis) []string {
	rule := string(h.SupportRef.Rule)
	switch {
	case strings.HasPrefix(rule, "lag."), strings.HasPrefix(rule, "stack."):
		return []string{"redundancy", "impact"}
	case h.SupportRef.Port == "":
		return nil
	case rule == "link.down", rule == "stp.down_port", h.SupportRef.CheckCode == "link_state":
		return []string{"dependencies", "impact"}
	case strings.HasPrefix(rule, "link."), strings.HasPrefix(rule, "flap."), rule == "optics.link_loss", rule == "counters.error_growth":
		return []string{"dependencies"}
	}
	return nil
}

// Action projects a step onto the native operation's input schema.
func (s DiagnosticStep) Action(filters map[string]any) Action {
	p := map[string]any{"batch": s.Batch}
	switch s.Operation {
	case "locate":
		maps.Copy(p, filters)
		p["why"] = true
		if s.To == "" {
			p["target"] = s.Target
		} else {
			p["targets"] = []string{s.Target, s.To}
		}
	case "path":
		p["source"], p["destination"], p["detail"] = s.Target, s.To, true
	case "port", "trend", "topology.peers":
		p["select"] = []string{"ip=" + s.Target}
	default:
		p["target"] = s.Target
	}
	if s.Port != "" {
		p["port"] = s.Port
	}
	if s.Metric != "" {
		p["metric"] = s.Metric
	}
	if s.Compare != "" {
		p["compare"] = s.Compare
	}
	if s.DeviceKey != "" {
		p["device-key"] = s.DeviceKey
	}
	return Action{Operation: "swtele." + s.Operation, Arguments: p}
}

// config retains the original object and comparison batch on both follow-ups.
func (seq *diagnosticSequence) config(index int, host, port, batch, previous string) {
	if host == "" || !swtele.ValidPortName(port) {
		return
	}
	step := DiagnosticStep{Operation: "drift", Target: host, Port: port, Batch: batch}
	seq.add(index, step)
	step.Operation, step.Compare = "intent", previous
	seq.add(index, step)
}
