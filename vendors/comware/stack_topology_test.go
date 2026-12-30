package comware_test

import (
	"strings"
	"testing"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors/comware"
)

func TestIRFTopologyWithdrawal(t *testing.T) {
	t.Parallel()
	const members = `Member ID  Role Priority CPU MAC Description
 *+1 Master 10 0200-0000-0001 --
   2 Standby 10 0200-0000-0002 --
   3 Standby 10 0200-0000-0003 --
`
	const links = `Member 1
IRF Port Interface Status
1 XGE1/0/1 UP
Member 2
IRF Port Interface Status
2 XGE2/0/2 UP
`
	const ring = `Topology Info
          IRF-Port1               IRF-Port2
MemberID  Link neighbor           Link neighbor      Belong To
1         UP   2                  UP   3             0200-0000-0001
2         UP   3                  UP   1             0200-0000-0001
3         UP   1                  UP   2             0200-0000-0001
`
	chain := strings.Replace(strings.Replace(ring, "UP   3             ", "DIS  --            ", 1), "3         UP   1", "3         DOWN --", 1)
	for _, tc := range []struct {
		name, topology, physical string
		want                     swtele.Opt[bool]
	}{
		{"ring", ring, links, swtele.Some(false)},
		{"chain", chain, links, swtele.Some(true)},
		{"missing peer", strings.Replace(ring, "UP   1", "UP   3", 1), links, swtele.Opt[bool]{}},
		{"contradiction", ring, strings.Replace(links, "XGE2/0/2 UP", "XGE2/0/2 DOWN", 1), swtele.Opt[bool]{}},
		{"unassigned physical", ring, "Member ID   Member Interfaces   Status\n1 XGE1/0/1(ctrl&data) Up\n", swtele.Opt[bool]{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d, err := comware.Decode(t.Context(), device.Device{Platform: "h3c"}, capture.Capture{Outputs: []capture.Output{
				out("display irf", members), out("display irf link", tc.physical), out("display irf topology", tc.topology),
			}}, comware.Options{})
			if err != nil || d.Stack == nil || !d.Coverage.Complete(swtele.DimStack) || len(d.Stack.Topology) != 6 || d.Stack.Topology[0].Neighbor.Or(0) != 2 {
				t.Fatalf("stack: %+v err %v issues %+v", d.Stack, err, d.Issues)
			}
			if split, ok := d.Stack.SplitAfter("XGE1/0/1"); !ok || split != tc.want {
				t.Fatalf("split=%v applies=%v, want %v", split, ok, tc.want)
			}
		})
	}
}
