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
	header, count, total := false, 0, false
	for _, l := range doc.Lines {
		s := strings.TrimSpace(l.Text)
		f := strings.Fields(s)
		key, _, _ := clidoc.Label(s)
		switch {
		case strings.Join(f, " ") == "remote local st poll reach delay vrf":
			header = true
		case key == "Total peers":
			total = true
			continue
		case clidoc.Rule(s), strings.Join(f, " ") == "* - selected for sync, + - peer mode(active),", s == "- - peer mode(passive), = - polled in client mode":
		case header && (len(f) == 6 || len(f) == 7):
			address := strings.TrimLeft(f[0], "*+-=")
			if _, err := netip.ParseAddr(address); err != nil {
				continue
			}
			if _, err := netip.ParseAddr(f[1]); err != nil {
				continue
			}
			stratum := clidoc.Stratum(f[2])
			reach, err := strconv.ParseUint(f[4], 8, 8)
			m := peerDelay.FindStringSubmatch(f[5])
			if !stratum.OK || err != nil || !clidoc.Uint(f[3]).OK || m == nil {
				continue
			}
			vrf := m[1]
			if len(f) == 7 {
				if vrf != "" {
					continue
				}
				vrf = f[6]
			}
			st.dev.System.NTP.Peers = append(st.dev.System.NTP.Peers, swtele.NTPPeer{Address: address, Stratum: stratum, Reachable: swtele.Some(reach > 0), Selected: swtele.Some(strings.HasPrefix(f[0], "*")), VRF: vrf})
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
}
