package nxos

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors/internal/clidoc"
)

func decodeClock(doc *clidoc.Doc, st *state) { clidoc.CiscoClock(doc, &st.dev.System, st.loc) }

// Some NX-OS releases right-justify the delay up against the VRF column.
var peerDelay = regexp.MustCompile(`^[-+]?\d+(?:\.\d+)?([A-Za-z_][A-Za-z0-9_.-]*)?$`)

func decodeNTP(doc *clidoc.Doc, st *state) {
	n := &st.dev.System.NTP
	header, count, total := false, 0, false
	for _, l := range doc.Lines {
		s := strings.TrimSpace(l.Text)
		f := strings.Fields(s)
		key, _, _ := clidoc.Label(s)
		switch {
		case strings.Join(f, " ") == "remote local st poll reach delay vrf":
			if header {
				doc.RejectNTP(n, &l)
				return
			}
			header = true
		case key == "Total peers":
			if total {
				doc.RejectNTP(n, &l)
				return
			}
			total = true
			continue
		case clidoc.Rule(s), strings.Join(f, " ") == "* - selected for sync, + - peer mode(active),", s == "- - peer mode(passive), = - polled in client mode":
		case header && (len(f) == 6 || len(f) == 7):
			peer, ok := parseNTPPeer(f)
			if !ok {
				continue
			}
			n.Peers = append(n.Peers, peer)
			count++
		default:
			continue
		}
		doc.Mark(l)
	}
	doc.CheckCount("Total peers", count)
	if !header || !total {
		doc.Issue(clidoc.IssueValue, nil)
	}
	doc.CheckNTP(n)
}

// parseNTPPeer accepts a six-column row with a fused delay/VRF field or
// a seven-column row. A selected marker may precede the peer mode.
func parseNTPPeer(f []string) (swtele.NTPPeer, bool) {
	var p swtele.NTPPeer
	address, selected := strings.CutPrefix(f[0], "*")
	if len(address) > 0 && strings.IndexByte("+-=", address[0]) >= 0 {
		address = address[1:]
	}
	if _, err := netip.ParseAddr(address); err != nil {
		return p, false
	}
	if _, err := netip.ParseAddr(f[1]); err != nil {
		return p, false
	}
	stratum := clidoc.Stratum(f[2])
	reach, err := strconv.ParseUint(f[4], 8, 8)
	m := peerDelay.FindStringSubmatch(f[5])
	if !stratum.OK || err != nil || !clidoc.Uint(f[3]).OK || m == nil {
		return p, false
	}
	vrf := m[1]
	if len(f) == 7 {
		if vrf != "" {
			return p, false
		}
		vrf = f[6]
	}
	return swtele.NTPPeer{
		Address: address, VRF: vrf, Stratum: stratum,
		Reachable: swtele.Some(reach > 0), Selected: swtele.Some(selected),
	}, true
}
