package panos

import (
	"strings"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors/internal/clidoc"
)

func decodeClock(doc *clidoc.Doc, st *state) {
	found := false
	for _, l := range doc.Lines {
		f := strings.Fields(l.Text)
		if len(f) != 6 {
			continue
		}
		v := clidoc.ClockTime("Mon Jan 2 15:04:05 2006", strings.Join(f[:4], " ")+" "+f[5], clidoc.ClockZone(f[4], st.loc))
		if v.OK {
			found = true
			st.dev.System.Clock = v
			doc.Mark(l)
		}
	}
	if !found {
		doc.Issue(clidoc.IssueValue, nil)
	}
}
func decodeNTP(doc *clidoc.Doc, st *state) {
	n := &st.dev.System.NTP
	var peer *swtele.NTPPeer
	for _, l := range doc.Lines {
		s := strings.TrimSpace(l.Text)
		switch {
		case s == "NTP state:":
		case strings.HasPrefix(s, "NTP synched to "):
			v := strings.TrimPrefix(s, "NTP synched to ")
			if len(strings.Fields(v)) != 1 {
				continue
			}
			n.State = swtele.NTPSynchronized
			n.Reference = v
		case s == "NTP not synched", s == "NTP not synchronized":
			n.State = swtele.NTPUnsynchronized
		case strings.HasPrefix(s, "NTP server: "):
			v := strings.TrimSpace(strings.TrimPrefix(s, "NTP server: "))
			if len(strings.Fields(v)) != 1 {
				continue
			}
			n.Peers = append(n.Peers, swtele.NTPPeer{Address: v})
			peer = &n.Peers[len(n.Peers)-1]
		case peer != nil && (s == "reachable: yes" || s == "reachable: no"):
			peer.Reachable = swtele.Some(s == "reachable: yes")
		case peer != nil && (s == "status: synched" || s == "status: available" || s == "status: unavailable"):
			peer.Selected = swtele.Some(s == "status: synched")
		case peer != nil && s == "authentication-type: none":
		default:
			continue
		}
		doc.Mark(l)
	}
	if n.State == "" {
		doc.Issue(clidoc.IssueValue, nil)
	}
}
