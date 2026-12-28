package clidoc

import (
	"net/netip"
	"strings"

	"github.com/gatework/netops/v2/parse"
	"github.com/gatework/swtele"
)

// RejectNTP prevents ambiguous output from supplying an apparent verdict,
// reference or selected peer. Only the command and line enter diagnostics.
func (d *Doc) RejectNTP(n *swtele.NTPStatus, line *parse.Line) {
	*n = swtele.NTPStatus{}
	d.Issue(IssueValue, line)
}

// CheckNTP reconciles explicit system status with peer tables. A selected
// peer, even one that is reachable, never supplies a system sync verdict.
func (d *Doc) CheckNTP(n *swtele.NTPStatus) {
	if n.State == swtele.NTPSynchronized && (badStratum(n.Stratum) || invalidReference(n.Reference)) {
		d.RejectNTP(n, nil)
		return
	}
	reference := ""
	if n.State == swtele.NTPSynchronized && n.Reference != "" {
		reference = ntpSource(n.Reference)
	}
	type peerKey struct{ address, vrf string }
	seen := make(map[peerKey]bool, len(n.Peers))
	selected := false
	for _, p := range n.Peers {
		k := peerKey{ntpSource(p.Address), p.VRF}
		if seen[k] {
			d.RejectNTP(n, nil)
			return
		}
		seen[k] = true
		chosen := p.Selected.Or(false)
		if reference != "" && k.address == reference {
			// A declared reference cannot also be reported as an
			// unavailable or unselected source in the same snapshot.
			if !p.Selected.Or(true) || !p.Reachable.Or(true) {
				d.RejectNTP(n, nil)
				return
			}
		}
		if !chosen {
			continue
		}
		if selected || !p.Reachable.Or(true) || badStratum(p.Stratum) || invalidReference(p.Address) ||
			reference != "" && reference != k.address {
			d.RejectNTP(n, nil)
			return
		}
		selected = true
	}
}

func badStratum(s swtele.Opt[int]) bool {
	return s.OK && (s.V < 1 || s.V > 15)
}

func invalidReference(s string) bool {
	if strings.EqualFold(s, ".INIT.") {
		return true
	}
	ip, err := netip.ParseAddr(s)
	return err == nil && ip.Unmap().IsUnspecified()
}

func ntpSource(s string) string {
	if ip, err := netip.ParseAddr(s); err == nil {
		return ip.Unmap().String()
	}
	return strings.ToLower(s)
}
