package workflow

import (
	"testing"
	"time"

	"github.com/gatework/swtele"
)

func TestExposureCountsOnlyLocalMACsAndDistinctObjects(t *testing.T) {
	t.Parallel()
	root, dist, edge := networkNode(1, "core"), networkNode(2, "distribution"), networkNode(3, "access")
	networkCable(root, "GE1/0/1", dist, "GE1/0/1")
	networkCable(root, "GE1/0/2", dist, "GE1/0/2")
	networkCable(dist, "GE1/0/3", edge, "GE1/0/4")
	for n, kind := range []swtele.MACKind{swtele.MACDynamic, swtele.MACStatic, swtele.MACRemote, swtele.MACBlocked, swtele.MACSystem} {
		root.L2.MACs = append(root.L2.MACs, swtele.MACEntry{MAC: swtele.MAC{2, 0, 0, 0, 0, byte(max(n, 1))}, VLAN: 10 + n, Port: "GE1/0/1", Kind: kind})
	}
	v := networkView(root, dist, edge)
	r := v.Exposure(root, "", 2)
	if r.ResultStatus() != "ok" || r.Devices != 2 || r.Ports != 3 || len(r.Items) != 3 ||
		r.Items[2].State != "inferred" || r.PotentialMACs == nil || *r.PotentialMACs != 1 {
		t.Fatal(r)
	}
	reverse := v.Exposure(edge, "GE1/0/4", 3)
	if len(reverse.Items) != 0 || reverse.PotentialMACs == nil || *reverse.PotentialMACs != 0 {
		t.Fatal(reverse)
	}
	root.Collect(swtele.DimMAC, root.Observed.Add(-2*time.Minute))
	if x := v.Exposure(root, "GE1/0/1", 2); x.ResultStatus() != "partial" || x.PotentialMACs != nil || x.Devices != 2 {
		t.Fatal(x)
	}
}
