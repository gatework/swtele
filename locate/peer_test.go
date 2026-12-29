package locate_test

import (
	"testing"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/topology"
)

func TestAccessPeerOnMemberOfAggregate(t *testing.T) {
	t.Parallel()
	for _, viaInterface := range []bool{false, true} {
		l := fleet()
		d := l.Device("access")
		const bundle = "Bridge-Aggregation1"
		member := d.Interfaces.Get("GE1/0/7")
		if viaInterface {
			member.Aggregate = bundle
		} else {
			d.Aggregates = []swtele.Aggregate{{Name: bundle, Members: []swtele.AggMember{{Port: "GE1/0/7", Selected: true}}}}
		}
		port(d, bundle, true).Kind = swtele.KindAggregate
		for i, e := range d.L2.MACs {
			if swtele.InterfaceKey(e.Port) == member.Key() {
				d.L2.MACs[i].Port = bundle
			}
		}
		// A duplicate advertisement on the same member is still one peer.
		d.Neighbors = append(d.Neighbors, d.Neighbors[1])
		l = ledger.New(l.Batch, l.At, l.Devices())
		result := locate.New(l, topology.Build(l), locate.Options{}).Locate("192.0.2.11")
		peer, ok := result.AccessPeer()
		if !ok || peer.Name != "ap-3f" || peer.Kind != locate.PeerAP {
			t.Errorf("interface membership %t: expected one AP on the aggregate, got %+v", viaInterface, result.Access)
		}
	}
}
