package swtele

import (
	"strconv"
	"strings"
)

// PartnerConflict compares a member's reported partner with an independently
// mapped peer. Missing or invalid identifiers cannot prove a mismatch or match.
func (m AggMember) PartnerConflict(peer AggMember, peerSystemID string) bool {
	left, right := lacpNumber(m.PartnerPort), lacpNumber(peer.LocalPort)
	if left != 0 && right != 0 && left != right {
		return true
	}
	a, ap := lacpSystem(m.PartnerID)
	b, bp := lacpSystem(peerSystemID)
	return !a.IsZero() && !b.IsZero() && (a != b || ap != 0 && bp != 0 && ap != bp)
}

func lacpNumber(text string) uint64 {
	s := strings.TrimSpace(text)
	base := 10
	if suffix, ok := strings.CutPrefix(strings.ToLower(s), "0x"); ok {
		base, s = 16, suffix
	}
	n, err := strconv.ParseUint(s, base, 16)
	if err != nil {
		return 0
	}
	return n
}

func lacpSystem(id string) (MAC, uint64) {
	priority, address, ok := strings.Cut(id, ",")
	if !ok {
		address, priority = id, ""
	}
	mac, err := ParseMAC(strings.TrimSpace(address))
	if err != nil || mac.Multicast() {
		return MAC{}, 0
	}
	return mac, lacpNumber(priority)
}
