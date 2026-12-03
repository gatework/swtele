package clidoc

import (
	"strings"

	"github.com/gatework/swtele"
)

// MergeCDP enriches an LLDP advertisement only when the port pair and
// remote identity match each other uniquely across both protocols.
func MergeCDP(dev *swtele.Device, cdp []swtele.Neighbor) {
	if len(cdp) == 0 {
		return
	}
	ports := func(n swtele.Neighbor) [2]string {
		return [2]string{swtele.InterfaceKey(n.LocalPort), swtele.InterfaceKey(n.Port)}
	}
	lldp := make(map[[2]string][]int)
	for i, n := range dev.Neighbors {
		if n.Protocol == "lldp" && n.LocalPort != "" && n.Port != "" {
			k := ports(n)
			lldp[k] = append(lldp[k], i)
		}
	}
	matches := make([]int, len(cdp))
	counts := make([]int, len(dev.Neighbors))
	for i, n := range cdp {
		match := -1
		for _, j := range lldp[ports(n)] {
			if sameNeighbor(dev.Neighbors[j], n) {
				counts[j]++
				if match == -1 {
					match = j
				} else {
					match = -2 // More than one compatible LLDP record.
				}
			}
		}
		matches[i] = match
	}
	for i, n := range cdp {
		j := matches[i]
		if j < 0 || counts[j] != 1 {
			dev.Neighbors = append(dev.Neighbors, n)
			continue
		}
		peer := &dev.Neighbors[j]
		*peer = peer.WithProtocolsOf(n)
		if n.Platform != "" {
			peer.Platform = n.Platform
		}
		if !peer.MgmtAddr.IsGlobalUnicast() && n.MgmtAddr.IsGlobalUnicast() {
			peer.MgmtAddr = n.MgmtAddr
		}
		if peer.System == "" {
			peer.System = n.System
		}
	}
}

func sameNeighbor(a, b swtele.Neighbor) bool {
	matched := false
	if a.MgmtAddr.IsGlobalUnicast() && b.MgmtAddr.IsGlobalUnicast() {
		if a.MgmtAddr != b.MgmtAddr {
			return false
		}
		matched = true
	}
	aName, bName := swtele.HostnameKey(a.System), swtele.HostnameKey(b.System)
	if aName == "" || bName == "" {
		return matched
	}
	aShort, _, aQualified := strings.Cut(aName, ".")
	bShort, _, bQualified := strings.Cut(bName, ".")
	return aName == bName || aShort == bShort && (!aQualified || !bQualified)
}

// OSPFEstablished recognizes a full adjacency and a healthy two-way DROther peer.
func OSPFEstablished(state string) bool {
	part, role, _ := strings.Cut(strings.ToUpper(state), "/")
	return part == "FULL" || (part == "2WAY" || part == "2-WAY") && role == "DROTHER"
}
