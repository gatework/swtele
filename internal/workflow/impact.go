package workflow

import (
	"fmt"
	"strings"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/topology"
)

// Impact separates direct evidence from possible service exposure. A MAC
// count is neither a user count nor evidence that traffic was interrupted.
type Impact struct {
	Summary string `json:"summary"`
	Role    string `json:"role,omitempty"`
	Peers   int    `json:"confirmed_peers"`
	MACs    *int   `json:"potential_macs,omitempty"`
}

// Impact estimates exposure for a single port in the observed batch.
func (v *View) Impact(mgmt, port string) *Impact {
	return v.portImpact(v.Manifest.Round(), mgmt, port)
}

func (v *View) portImpact(round ledger.Round, mgmt, port string) *Impact {
	if port == "" || v.Ledger == nil || v.Graph == nil {
		return nil
	}
	d := v.Ledger.Device(mgmt)
	if d == nil || !round.Status(d, swtele.DimInterfaces).Complete() || d.Interfaces.Get(port) == nil {
		return nil
	}
	at := d.CollectedAt(swtele.DimInterfaces)
	if at.IsZero() {
		return nil
	}
	skew := v.Manifest.ObservationSkew
	window := topology.Window{}.With(at)
	impact := &Impact{Role: d.Identity.Role}
	links, ok := window.Add(d.CollectedAt(swtele.DimNeighbors), skew)
	if ok && round.Status(d, swtele.DimNeighbors).Complete() {
		seen := map[*swtele.Device]bool{}
		for link := range v.Graph.LinksOn(d, port) {
			peer := link.B.Device
			if !link.ConfirmedWith() || link.B.Ambiguous || link.A.Ambiguous || peer == d || !round.Status(peer, swtele.DimNeighbors).Complete() {
				continue
			}
			if _, valid := links.Add(peer.CollectedAt(swtele.DimNeighbors), skew); valid {
				seen[peer] = true
			}
		}
		impact.Peers = len(seen)
	}
	var parts []string
	if impact.Peers > 0 {
		parts = append(parts, fmt.Sprintf("确认直连 %d 台受管设备", impact.Peers))
	}
	if d.Aggregate(port) != nil {
		var valid bool
		window, valid = window.Add(d.CollectedAt(swtele.DimAggregates), skew)
		if !valid || !round.Status(d, swtele.DimAggregates).Complete() {
			window = topology.Window{}
		}
	}
	if _, ok := window.Add(d.CollectedAt(swtele.DimMAC), skew); !window.First.IsZero() && ok && round.Status(d, swtele.DimMAC).Complete() {
		count := localMACCount(d, port)
		impact.MACs = &count
		parts = append(parts, fmt.Sprintf("本口学到 %d 个不同的本地 MAC", count))
	}
	parts = append(parts, "实际业务影响待核实")
	impact.Summary = strings.Join(parts, "，")
	return impact
}
