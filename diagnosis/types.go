// Package diagnosis interprets checks on a single scoped observation. It never
// collects evidence or mutates the ledger used by other analyses.
package diagnosis

import (
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/priority"
)

// Issue keeps the technical finding separate from urgency and notification state.
type Issue struct {
	Key        string          `json:"key,omitempty"`
	ObservedAt time.Time       `json:"observed_at,omitzero"`
	Finding    assess.Finding  `json:"finding"`
	Rank       priority.Result `json:"rank"`
	Silenced   bool            `json:"silenced"`
}

// Request chooses a symptom and the type of object being investigated.
type Request struct {
	Symptom string `json:"symptom"`
	Device  bool   `json:"device"`
	Port    string `json:"port,omitempty"`
	To      string `json:"to,omitempty"`
}

// Symptoms lists the supported diagnostic scenarios.
func Symptoms() []string { return []string{"auto", "offline", "slow", "loss", "intermittent"} }

// Dimensions returns the measurements useful to this scenario. Endpoint
// discovery is a separate step so an IP argument is never a dial target.
func (r Request) Dimensions() []evidence.Dimension {
	dims := []evidence.Dimension{swtele.DimInterfaces, swtele.DimNeighbors, swtele.DimAggregates}
	if r.Device && r.Port == "" {
		dims = append(dims, swtele.DimCPU, swtele.DimMemory, swtele.DimEnvironment, swtele.DimStack, swtele.DimMAD, swtele.DimOSPF, swtele.DimBGP)
	}
	if r.Symptom != "offline" {
		dims = append(dims, swtele.DimCounters, swtele.DimOptics)
	}
	if r.Symptom == "auto" || r.Symptom == "loss" || r.Symptom == "slow" {
		dims = append(dims, swtele.DimRates)
	}
	if r.Symptom == "auto" || r.Symptom == "offline" || r.Symptom == "intermittent" {
		dims = append(dims, swtele.DimLogs, swtele.DimFlap)
	}
	if r.Symptom == "auto" || r.Symptom == "offline" || r.To != "" {
		dims = append(dims, swtele.DimSTP)
	}
	if r.Symptom == "intermittent" {
		dims = append(dims, swtele.DimVersion)
	}
	if r.To != "" {
		dims = append(dims, swtele.DimForwarding)
	}
	return dims
}

// Subject names a device and optionally a physical or logical interface.
type Subject struct {
	Device string `json:"device"`
	Mgmt   string `json:"mgmt"`
	Port   string `json:"port,omitempty"`
}

// Check states distinguish an explicit negative from absent evidence.
const (
	Normal        = "normal"
	Abnormal      = "abnormal"
	Unknown       = "insufficient"
	NotApplicable = "not_applicable"
)

// CheckResult is a direct observation, scoped to its actual sample time.
type CheckResult struct {
	Code      string             `json:"code"`
	Gap       string             `json:"gap,omitempty"`
	DeltaText string             `json:"delta_text,omitempty"`
	Subject   Subject            `json:"subject"`
	Dimension evidence.Dimension `json:"dimension,omitempty"`
	At        time.Time          `json:"at,omitzero"`
	Name      string             `json:"name"`
	State     string             `json:"state"`
	Detail    string             `json:"detail"`
}

// Hypothesis explains a possible cause and how to distinguish alternatives.
type Hypothesis struct {
	Code        string        `json:"code"`
	SupportRef  EvidenceRef   `json:"support_ref"`
	CounterRefs []EvidenceRef `json:"counter_refs,omitempty"`
	// Zero-based positions in the ordered read actions of this response.
	ActionIndexes   []int  `json:"action_indexes,omitempty"`
	Cause           string `json:"cause"`
	Counterevidence string `json:"counterevidence"`
	Support         string `json:"support"`
	Verify          string `json:"verify"`
}

// Report summarizes current observations independently of notification filters.
type Report struct {
	Checks     []CheckResult `json:"checks"`
	Issues     []Issue       `json:"issues"`
	Hypotheses []Hypothesis  `json:"hypotheses,omitempty"`
}

// Incomplete reports a required check for which a fact is missing.
func (r Report) Incomplete() bool {
	observed := false
	for _, c := range r.Checks {
		if c.State == Unknown {
			return true
		}
		if c.State != NotApplicable {
			observed = true
		}
	}
	return !observed
}

// Conclusion describes only what was checked, never application reachability.
func (r Report) Conclusion() string {
	if len(r.Issues) > 0 {
		return r.Issues[0].Finding.Title
	}
	for _, c := range r.Checks {
		if c.State == Abnormal {
			return c.Name + "异常，" + c.Detail
		}
	}
	if r.Incomplete() {
		return "证据不足，暂时无法排除故障"
	}
	return "本次检查未发现异常，端到端业务仍需实测"
}
