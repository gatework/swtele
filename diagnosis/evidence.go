package diagnosis

import (
	"slices"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
)

// EvidenceRef names a finding or a check in the enclosing diagnostic batch.
// It remains valid when its detail row is on another page.
type EvidenceRef struct {
	Mgmt       string             `json:"mgmt"`
	Port       string             `json:"port,omitempty"`
	IssueKey   string             `json:"issue_key,omitempty"`
	Rule       assess.RuleID      `json:"rule,omitempty"`
	Metrics    []string           `json:"metrics,omitempty"`
	CheckCode  string             `json:"check_code,omitempty"`
	Dimension  evidence.Dimension `json:"dimension,omitempty"`
	ObservedAt time.Time          `json:"observed_at,omitzero"`
}

func (i Issue) reference() EvidenceRef {
	return EvidenceRef{Mgmt: management(i), Port: i.Rank.Port, IssueKey: i.Key, Rule: i.Finding.Rule,
		Metrics: MetricsForFinding(i.Finding), ObservedAt: i.ObservedAt}
}

func (c CheckResult) reference() EvidenceRef {
	return EvidenceRef{Mgmt: c.Subject.Mgmt, Port: c.Subject.Port, CheckCode: c.Code, Dimension: c.Dimension, ObservedAt: c.At}
}

// MetricsForFinding selects public measurements by the rule's typed fields.
// Counter names are emitted by the rule when its threshold was crossed.
// A missing counter field is not evidence that CRC caused the finding.
func MetricsForFinding(f assess.Finding) []string {
	switch f.Rule {
	case "counters.error_growth":
		var names []string
		for _, field := range f.Fields {
			if field.Key != "counter" {
				continue
			}
			name := field.Value
			switch name {
			case "CRC":
				name = "crc"
			case "input_errors":
				name = "errors"
			case "giants", "runts", "output_errors":
			default:
				continue
			}
			if !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
		return names
	case "counters.discard_growth":
		return []string{"discards"}
	case "capacity.utilization":
		return []string{"util"}
	case "optics.rx_power", "optics.rx_margin", "optics.link_loss", "optics.lane_imbalance":
		return []string{"rx"}
	case "health.cpu":
		return []string{"cpu"}
	case "health.memory":
		return []string{"mem"}
	case "health.temperature":
		return []string{"temp"}
	}
	return nil
}

// A negative observation limits a hypothesis, it cannot clear a finding.
// Restrict the comparison to the same interface and observation clock.
func counterEvidence(ref EvidenceRef, checks []CheckResult) []EvidenceRef {
	if ref.Port == "" || ref.ObservedAt.IsZero() {
		return nil
	}
	var refs []EvidenceRef
	for _, c := range checks {
		if c.Subject.Mgmt != ref.Mgmt || !c.At.Equal(ref.ObservedAt) || swtele.InterfaceKey(c.Subject.Port) != swtele.InterfaceKey(ref.Port) {
			continue
		}
		switch ref.Rule {
		case "link.down", "lag.down":
			if c.Dimension == swtele.DimInterfaces && c.Code == "link_state" && c.State == Normal {
				refs = append(refs, c.reference())
			}
		case "capacity.utilization":
			if c.Dimension == swtele.DimCounters && c.Code == "discards" && c.State == Observed && c.DeltaText == "0" {
				refs = append(refs, c.reference())
			}
		case "optics.rx_power", "optics.rx_margin", "optics.link_loss", "optics.lane_imbalance":
			if c.Dimension == swtele.DimCounters && (c.Code == "crc" || c.Code == "errors") && c.State == Observed && c.DeltaText == "0" {
				refs = append(refs, c.reference())
			}
		}
	}
	return refs
}
