package priority_test

import (
	"testing"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/priority"
)

func TestAggregateEvidenceContradictions(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"unlisted member", "selected shutdown", "unlisted after recovery", "missing aggregate time"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			const second = "GE1/0/2"
			d := node(1, "distribution", 1)
			physical(d, port, swtele.StateDown).Aggregate = "Po1"
			extra := physical(d, second, swtele.StateUp)
			extra.Aggregate = "Port-channel1"
			d.Aggregates = []swtele.Aggregate{{Name: "Po1", Members: []swtele.AggMember{{Port: port, Status: "D"}}}}
			switch scenario {
			case "missing aggregate time":
				extra.Aggregate = ""
				delete(d.Collected, swtele.DimAggregates)
			case "selected shutdown":
				extra.Admin, extra.Oper = swtele.StateDown, swtele.StateDown
				d.Aggregates[0].Members = append(d.Aggregates[0].Members, swtele.AggMember{Port: second, Status: "P", Selected: true})
			case "unlisted after recovery":
				d.Interfaces.Get(port).Oper = swtele.StateUp
				d.Aggregates[0].Members[0].Status = "P"
				d.Aggregates[0].Members[0].Selected = true
			}
			e := engine(priority.Options{}, priority.Policy{}, d)
			fs := e.Findings(d)
			if scenario == "unlisted after recovery" {
				if len(fs) != 0 {
					t.Fatalf("unexpected outage: %+v", fs)
				}
			} else {
				if len(fs) != 1 || fs[0].Rule != priority.LinkDown {
					t.Fatalf("expected only the observed member outage: %+v", fs)
				}
				if rank := e.Evaluate(d, fs[0]); rank.Priority != priority.P1 || rank.Group != "" {
					t.Fatalf("unverified group or priority: %+v", rank)
				}
			}
			if e.Recovered(d, finding(d, "Po1", priority.AggregateDown, assess.SeverityHigh)) {
				t.Fatal("conflicting membership proved aggregate recovery")
			}
		})
	}
}
