package alteon

import (
	"regexp"
	"strings"
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors/internal/clidoc"
)

var clockZone = regexp.MustCompile(`^Time zone: [A-Za-z0-9/ +_-]+ \(GMT offset ([+-])(\d{1,2}:\d{2})\)$`)

func decodeClock(doc *clidoc.Doc, st *state) {
	found := false
	loc := st.loc
	for _, l := range doc.Lines {
		if m := clockZone.FindStringSubmatch(strings.TrimSpace(l.Text)); m != nil {
			loc = clidoc.ClockOffset(m[1], m[2])
			if loc != nil {
				doc.Mark(l)
			}
		}
	}
	for _, l := range doc.Lines {
		if t := clidoc.ClockTime("15:04:05 Mon Jan 2, 2006", strings.TrimSpace(l.Text), loc); t.OK {
			found = true
			st.clockZone = loc
			st.dev.System.Clock = t
			doc.Mark(l)
		}
	}
	if !found {
		doc.Issue(clidoc.IssueValue, nil)
	}
}

func decodeNTP(doc *clidoc.Doc, st *state) {
	n := &st.dev.System.NTP
	loc := st.clockZone
	if loc == nil {
		loc = st.loc
	}
	header := false
	roles := make(map[string]bool, 2)
	var peer *swtele.NTPPeer
	for _, l := range doc.Lines {
		s := strings.TrimSpace(l.Text)
		k, v, _ := clidoc.Label(s)
		switch {
		case s == "NTP server statistics:":
			if header {
				doc.RejectNTP(n, &l)
				return
			}
			header = true
		case header && (s == "Primary Server:" || s == "Secondary Server:"):
			role := strings.ToLower(strings.Fields(s)[0])
			if roles[role] {
				doc.RejectNTP(n, &l)
				return
			}
			roles[role] = true
			n.Peers = append(n.Peers, swtele.NTPPeer{Role: role})
			peer = &n.Peers[len(n.Peers)-1]
		case clidoc.Rule(s):
		case s == "Last update based on response from primary server.", s == "Last update based on response from secondary server.":
			if n.LastUpdateSource != "" {
				doc.RejectNTP(n, &l)
				return
			}
			n.LastUpdateSource = strings.Fields(s)[6]
		default:
			if !readNTPStat(n, peer, k, v, loc) {
				doc.RejectNTP(n, &l)
				return
			}
		}
		doc.Mark(l)
	}
	if !header || peer == nil {
		doc.Issue(clidoc.IssueValue, nil)
	}
	for _, p := range n.Peers {
		if !p.Requests.OK || !p.Responses.OK || !p.Updates.OK {
			doc.Issue(clidoc.IssueValue, nil)
		}
	}
}

func readNTPStat(n *swtele.NTPStatus, peer *swtele.NTPPeer, key, value string, loc *time.Location) bool {
	if key == "Last update time" || key == "Current system time" {
		t := clidoc.ClockTime("15:04:05 Mon Jan 2, 2006", value, loc)
		if !t.OK || key == "Last update time" && n.LastUpdate.OK {
			return false
		}
		if key == "Last update time" {
			n.LastUpdate = t
		}
		return true
	}

	if peer == nil {
		return false
	}
	var counter *swtele.Opt[uint64]
	switch key {
	case "Requests Sent":
		counter = &peer.Requests
	case "Responses Received":
		counter = &peer.Responses
	case "Updates":
		counter = &peer.Updates
	default:
		return false
	}
	if counter.OK {
		return false
	}
	*counter = clidoc.Uint(value)
	return counter.OK
}
