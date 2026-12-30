package priority_test

import (
	"testing"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/priority"
)

func TestRecoveryRequiresForwardingMembers(t *testing.T) {
	t.Parallel()
	d := node(1, "distribution", 100)
	physical(d, port, swtele.StateUp).Aggregate = "Po1"
	d.Aggregates = []swtele.Aggregate{{Name: "Po1", Mode: swtele.AggLACP, Members: []swtele.AggMember{{
		Port: port, Selected: true, Flags: "ACDEF", PartnerFlags: "ACDE",
	}}}}
	assert := func(want bool) {
		t.Helper()
		e := engine(priority.Options{}, priority.Policy{}, d)
		if e.Recovered(d, finding(d, "Po1", priority.AggregateDown, assess.SeverityHigh)) != want {
			t.Fatalf("want recovered=%v, group %+v", want, d.Aggregates[0])
		}
	}
	assert(false)
	d.Aggregates[0].Members[0].PartnerFlags = ""
	assert(false)
	d.Aggregates[0].Members[0].PartnerFlags = "CDEF"
	assert(true)
	d.Aggregates[0].MinLinks = swtele.Some(2)
	assert(false)
}
