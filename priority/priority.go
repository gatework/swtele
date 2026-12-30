// Package priority assigns operational urgency independently of rule severity.
// Decisions describe the evidence used for ranking. They never silence a rule.
package priority

import "github.com/gatework/netops/v2/assess"

// Level orders operational urgency from immediate response to information.
type Level string

// Response levels in descending order of urgency.
const (
	P0 Level = "P0"
	P1 Level = "P1"
	P2 Level = "P2"
	P3 Level = "P3"
	P4 Level = "P4"
)

// Additional runtime checks for an administratively enabled link and a
// complete loss of active aggregate members, respectively.
const (
	LinkDown      assess.RuleID = "link.down"
	AggregateDown assess.RuleID = "lag.down"
)

// Result explains one operational decision. Group identifies the shared
// failure domain only when the relationship is supported by observations.
type Result struct {
	Priority   Level    `json:"priority"`
	Importance string   `json:"importance"`
	Port       string   `json:"port,omitempty"`
	Reasons    []string `json:"reasons"`
	Group      string   `json:"group,omitempty"`
	Impact     string   `json:"impact,omitempty"`
	Critical   bool     `json:"critical,omitempty"`
	Primary    bool     `json:"primary,omitempty"`
}

// Valid reports whether l is one of the supported levels.
func (l Level) Valid() bool {
	return l == P0 || l == P1 || l == P2 || l == P3 || l == P4
}
