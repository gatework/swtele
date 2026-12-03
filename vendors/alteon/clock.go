package alteon

import (
	"regexp"
	"strings"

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
	var peer *swtele.NTPPeer
	for _, l := range doc.Lines {
		s := strings.TrimSpace(l.Text)
		k, v, _ := clidoc.Label(s)
		switch {
		case s == "NTP server statistics:":
			header = true
		case header && (s == "Primary Server:" || s == "Secondary Server:"):
			n.Peers = append(n.Peers, swtele.NTPPeer{Role: strings.ToLower(strings.Fields(s)[0])})
			peer = &n.Peers[len(n.Peers)-1]
		case clidoc.Rule(s):
		case s == "Last update based on response from primary server.", s == "Last update based on response from secondary server.":
			n.LastUpdateSource = strings.Fields(s)[6]
		case k == "Last update time" || k == "Current system time":
			t := clidoc.ClockTime("15:04:05 Mon Jan 2, 2006", v, loc)
			if !t.OK {
				continue
			}
			if k == "Last update time" {
				n.LastUpdate = t
			}
		case peer != nil:
			value := clidoc.Uint(v)
			if !value.OK {
				continue
			}
			switch k {
			case "Requests Sent":
				peer.Requests = value
			case "Responses Received":
				peer.Responses = value
			case "Updates":
				peer.Updates = value
			default:
				continue
			}
		default:
			continue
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
