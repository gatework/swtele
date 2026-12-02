package cli

import (
	"cmp"
	"slices"
	"strings"

	"github.com/gatework/netops/assess"
	"github.com/gatework/netops/lifecycle"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
)

func findingField(f assess.Finding, key string) string {
	for _, field := range f.Fields {
		if field.Key == key {
			return field.Value
		}
	}
	return ""
}

type findingID struct {
	rule   assess.RuleID
	object string
}

// Keep measurements and display names out of the identity. Sub-objects of
// the same port (lanes, directions) can appear or clear independently.
func findingKey(f assess.Finding) findingID {
	subject := assess.NewSubject("device", findingField(f, "mgmt"))
	for _, p := range f.Subject.Parts()[1:] {
		if p.Kind == "interface" {
			p.Key = swtele.InterfaceKey(p.Key)
		}
		subject = subject.Child(p.Kind, p.Key)
	}
	for _, key := range []string{"lane", "direction", "component", "vrf", "family", "router_id", "peer_mgmt", "peer_port"} {
		if value := findingField(f, key); value != "" {
			if key == "peer_port" {
				value = swtele.InterfaceKey(value)
			}
			subject = subject.Child(key, value)
		}
	}
	path, _ := subject.MarshalText()
	return findingID{rule: f.Rule, object: string(path)}
}

type deviceRules struct {
	assessment workflow.DeviceAssessment
	ran        map[assess.RuleID]bool
}

func (r deviceRules) comparable(f assess.Finding) bool {
	if r.assessment.Target == nil {
		return false
	}
	if strings.HasPrefix(string(f.Rule), "lifecycle.") {
		s := r.assessment.Lifecycle
		return s != "" && s != lifecycle.StatusUnmanaged && (s != lifecycle.StatusUnknown || f.Rule == "lifecycle.unknown")
	}
	return r.ran[f.Rule] && r.assessment.Comparable(f)
}

// changedFindings returns findings unique to source when the other batch
// could evaluate the same rule on the same device and object.
func changedFindings(source, other []workflow.DeviceAssessment, keep func(assess.Finding) bool) []assess.Finding {
	devices := make(map[string]deviceRules, len(other))
	existing := make(map[findingID]bool)
	for _, d := range other {
		ran := make(map[assess.RuleID]bool, len(d.Assessment.Rules))
		for _, r := range d.Assessment.Rules {
			ran[r.Rule] = r.State == assess.RuleRan
		}
		devices[d.Device.Identity.Mgmt.String()] = deviceRules{d, ran}
		for _, f := range d.Assessment.Findings {
			if keep(f) {
				existing[findingKey(f)] = true
			}
		}
	}
	var out []assess.Finding
	for _, d := range source {
		other := devices[d.Device.Identity.Mgmt.String()]
		for _, f := range d.Assessment.Findings {
			if keep(f) && !existing[findingKey(f)] && d.Comparable(f) && other.comparable(f) {
				out = append(out, f)
			}
		}
	}
	slices.SortStableFunc(out, func(a, b assess.Finding) int { return cmp.Compare(b.Severity, a.Severity) })
	return out
}
