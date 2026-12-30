package priority_test

import (
	"testing"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/priority"
)

func TestCriticalServicePortOverridesAccessDefaults(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, importance string
		want             priority.Level
	}{
		{"ordinary access", "", priority.P2},
		{"normal", "normal", priority.P2},
		{"high", "high", priority.P1},
		{"critical", "critical", priority.P1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			const other = "GE1/0/2"
			d := node(1, "core", 1)
			d.Interfaces.Get(port).Switching = &swtele.Switchport{Mode: swtele.ModeAccess}
			physical(d, other, swtele.StateUp).Switching = &swtele.Switchport{Mode: swtele.ModeAccess}
			var policy priority.Policy
			if tc.importance != "" {
				policy.Overrides = []priority.Override{{
					Match:      priority.Match{Device: d.Identity.Mgmt.String(), Port: "GigabitEthernet1/0/1"},
					Importance: tc.importance,
				}}
			}
			e := engine(priority.Options{}, policy, d)
			for _, check := range []struct {
				port string
				want priority.Level
			}{{port, tc.want}, {other, priority.P2}} {
				f := finding(d, check.port, "optics.module", assess.SeverityMedium)
				if r := e.Evaluate(d, f); r.Priority != check.want || r.Critical {
					t.Errorf("runtime alert on %s: %+v, want %s", check.port, r, check.want)
				}
				f.Rule, f.Category = "stp.edge_unguarded", assess.CategoryConfiguration
				if r := e.Evaluate(d, f); r.Priority != priority.P2 {
					t.Errorf("configuration issue promoted: %+v", r)
				}
			}
		})
	}
}
