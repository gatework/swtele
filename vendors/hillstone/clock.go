package hillstone

import (
	"regexp"
	"strings"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors/internal/clidoc"
)

func decodeClock(doc *clidoc.Doc, st *state) {
	found := false
	loc := st.loc
	for _, l := range doc.Lines {
		if s, ok := strings.CutPrefix(strings.TrimSpace(l.Text), "Current time zone: "); ok {
			loc = clidoc.ClockZone(s, st.loc)
			if loc != nil {
				doc.Mark(l)
			}
		}
	}
	for _, l := range doc.Lines {
		if t := clidoc.ClockTime("2006-01-02 15:04:05 Monday", strings.TrimSpace(l.Text), loc); t.OK {
			found = true
			st.dev.System.Clock = t
			doc.Mark(l)
		}
	}
	if !found {
		doc.Issue(clidoc.IssueValue, nil)
	}
}

var ntpClient = regexp.MustCompile(`^ntp client is (enabled|disabled), authentication is (enabled|disabled)$`)
var ntpServer = regexp.MustCompile(`^ntp server ([A-Za-z0-9:.%-]+), vrouter (\S+?)(?: source [^, ]+)?, (?:prefer, )?last sync: (?:N/A|\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} \((?:Success|Error)\))$`)
var ntpSettings = regexp.MustCompile(`^(?:ntp version is [1-4]|ntp query-interval is \d+ minutes?, max-adjustment time is \d+ seconds?)$`)

func decodeNTP(doc *clidoc.Doc, st *state) {
	n := &st.dev.System.NTP
	for _, l := range doc.Lines {
		s := strings.TrimSpace(l.Text)
		switch {
		case ntpClient.MatchString(s):
			if n.ClientEnabled.OK {
				doc.RejectNTP(n, &l)
				return
			}
			enabled := ntpClient.FindStringSubmatch(s)[1] == "enabled"
			n.ClientEnabled = swtele.Some(enabled)
			if !enabled {
				n.State = swtele.NTPDisabled
			}
		case ntpServer.MatchString(s):
			m := ntpServer.FindStringSubmatch(s)
			n.Peers = append(n.Peers, swtele.NTPPeer{Address: m[1], VRF: m[2]})
		case ntpSettings.MatchString(s):
		default:
			continue
		}
		doc.Mark(l)
	}
	if !n.ClientEnabled.OK {
		doc.Issue(clidoc.IssueValue, nil)
	}
	doc.CheckNTP(n)
}
