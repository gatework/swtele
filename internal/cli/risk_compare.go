package cli

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/lifecycle"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/check"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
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
	for _, key := range []string{"lane", "direction", "component", "vrf", "family", "process", "router_id", "peer_mgmt", "peer_port"} {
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

type findingGap struct {
	Batch   string        `json:"batch"`
	Mgmt    string        `json:"mgmt"`
	Rule    assess.RuleID `json:"rule"`
	Subject string        `json:"subject"`
	Lane    string        `json:"lane,omitempty"`
	Reason  string        `json:"reason"`
}

type assessmentSide struct {
	batch    string
	round    ledger.Round
	devices  map[string]deviceRules
	findings map[findingID]bool
}

func assessmentOf(v *workflow.View, results []workflow.DeviceAssessment) assessmentSide {
	m := v.Manifest
	if m.Batch == "" {
		for _, d := range v.Ledger.Devices() {
			m.Devices = append(m.Devices, d.Identity.Mgmt.String())
		}
	}
	side := assessmentSide{batch: v.Ledger.Batch, round: m.Round(), devices: map[string]deviceRules{}, findings: map[findingID]bool{}}
	for _, d := range results {
		ran := map[assess.RuleID]bool{}
		for _, r := range d.Assessment.Rules {
			ran[r.Rule] = r.State == assess.RuleRan
		}
		side.devices[d.Device.Identity.Mgmt.String()] = deviceRules{d, ran}
		for _, f := range d.Assessment.Findings {
			side.findings[findingKey(f)] = true
		}
	}
	return side
}

func (s assessmentSide) gap(src workflow.DeviceAssessment, f assess.Finding, requires []evidence.Dimension) string {
	d := src.Device
	h := d.Identity.Mgmt.String()
	if r := s.round.HostGap(h); r != "" {
		return r
	}
	other := s.devices[h]
	if other.assessment.Target == nil {
		return "missing_observation"
	}
	if !d.SameObservation(other.assessment.Device.Identity) {
		return "identity_changed"
	}
	if reason := s.coverageGap(other.assessment.Device, f, requires); reason != "" {
		return reason
	}
	if raw := findingField(f, "peer_mgmt"); raw != "" {
		if reason := s.round.HostGap(raw); reason != "" {
			return reason
		}
		ip, _ := netip.ParseAddr(raw)
		peer, original := other.assessment.Ledger.ByMgmt(ip), src.Ledger.ByMgmt(ip)
		if peer == nil || original == nil {
			return "missing_observation"
		}
		if !peer.SameObservation(original.Identity) {
			return "identity_changed"
		}
		if reason := s.coverageGap(peer, f, requires); reason != "" {
			return reason
		}
	}
	if !other.comparable(f) {
		return "missing_sample"
	}
	return ""
}

func (s assessmentSide) coverageGap(d *swtele.Device, f assess.Finding, requires []evidence.Dimension) string {
	for _, dim := range requires {
		if dim == check.DimRoutingPeers {
			// Either protocol admits the rule, but only its own table can confirm a transition.
			parts := f.Subject.Parts()
			if len(parts) == 0 {
				return "missing_sample"
			}
			peer := swtele.Peer{Proto: swtele.Protocol(parts[len(parts)-1].Kind)}
			dim = peer.Dimension()
		}
		if status := s.round.Status(d, dim); !status.Complete() {
			return string(status)
		}
	}
	return ""
}

// changedFindings tests both sides before accepting a transition or attributing a gap.
func changedFindings(source []workflow.DeviceAssessment, left, right assessmentSide, keep func(assess.Finding) bool, requires map[assess.RuleID][]evidence.Dimension) ([]assess.Finding, []findingGap) {
	var out []assess.Finding
	var gaps []findingGap
	for _, d := range source {
		for _, f := range d.Assessment.Findings {
			if !keep(f) {
				continue
			}
			batch, reason := left.batch, left.gap(d, f, requires[f.Rule])
			if reason == "" {
				batch, reason = right.batch, right.gap(d, f, requires[f.Rule])
			}
			if reason != "" {
				gaps = append(gaps, findingGap{batch, d.Device.Identity.Mgmt.String(), f.Rule, f.Subject.String(), findingField(f, "lane"), reason})
				continue
			}
			if !right.findings[findingKey(f)] {
				out = append(out, f)
			}
		}
	}
	slices.SortStableFunc(out, func(a, b assess.Finding) int { return cmp.Compare(b.Severity, a.Severity) })
	return out, gaps
}
