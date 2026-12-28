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

func ntpState(s string) (swtele.NTPState, string) {
	if s == "NTP not synched" || s == "NTP not synchronized" {
		return swtele.NTPUnsynchronized, ""
	}
	if ref, ok := strings.CutPrefix(s, "NTP synched to "); ok && len(strings.Fields(ref)) == 1 {
		return swtele.NTPSynchronized, strings.TrimSpace(ref)
	}
	return "", ""
}

func decodeNTP(doc *clidoc.Doc, st *state) {
	n := &st.dev.System.NTP
	var peer *swtele.NTPPeer
	for _, l := range doc.Lines {
		s := strings.TrimSpace(l.Text)
		state, ref := ntpState(s)
		switch {
		case s == "NTP state:":
		case state != "":
			if n.State != "" {
				doc.RejectNTP(n, &l)
				return
			}
			n.State, n.Reference = state, ref
		case strings.HasPrefix(s, "NTP server: "):
			v := strings.TrimSpace(strings.TrimPrefix(s, "NTP server: "))
			if len(strings.Fields(v)) != 1 {
				continue
			}
			n.Peers = append(n.Peers, swtele.NTPPeer{Address: v})
			peer = &n.Peers[len(n.Peers)-1]
		case peer != nil && (s == "reachable: yes" || s == "reachable: no"):
			if peer.Reachable.OK {
				doc.RejectNTP(n, &l)
				return
			}
			peer.Reachable = swtele.Some(s == "reachable: yes")
		case peer != nil && (s == "status: synched" || s == "status: available" || s == "status: unavailable"):
			if peer.Selected.OK {
				doc.RejectNTP(n, &l)
				return
			}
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
	doc.CheckNTP(n)
}
