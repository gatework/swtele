package comware

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors/internal/clidoc"
)

func decodeClock(doc *clidoc.Doc, st *state) {
	zones := map[string]*time.Location{}
	for _, l := range doc.Lines {
		f := strings.Fields(l.Text)
		if len(f) == 6 && strings.Join(f[:3], " ") == "Time Zone :" {
			loc := clidoc.ClockOffset(f[4], f[5])
			zones[f[3]] = loc
			if loc != nil {
				doc.Mark(l)
			}
		}
	}
	found := false
	for _, l := range doc.Lines {
		f := strings.Fields(l.Text)
		if len(f) != 4 {
			continue
		}
		loc, declared := zones[f[1]]
		if !declared {
			loc = clidoc.ClockZone(f[1], st.loc)
		}
		v := clidoc.ClockTime("15:04:05 Mon 01/02/2006", f[0]+" "+f[2]+" "+f[3], loc)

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

var leapBits = regexp.MustCompile(`^(?:[01]{2}|[0-3])$`)
var clockPrecision = regexp.MustCompile(`^2\^-?\d+$`)
var ntpTimestamp = regexp.MustCompile(`^[[:xdigit:]]{8}\.[[:xdigit:]]{8}$`)

func ntpStatusField(key, value string, loc *time.Location) bool {
	switch key {
	case "Leap indicator":
		return leapBits.MatchString(value)
	case "Clock precision":
		return clockPrecision.MatchString(value)
	case "Local mode":
		return value == "client" || value == "server" || value == "peer"
	case "Reference clock ID":
		_, err := netip.ParseAddr(value)
		return err == nil
	case "Reference time":
		fields := strings.Fields(value)
		return len(fields) == 6 && ntpTimestamp.MatchString(fields[0]) && clidoc.ClockTime("Mon, Jan 2 2006 15:04:05", strings.Join(fields[1:], " "), loc).OK
	}
	f := strings.Fields(value)
	if len(f) != 2 {
		return false
	}
	switch key {
	case "Clock jitter":
		return f[1] == "s" && clidoc.Decimals(f[:1])
	case "Stability":
		return f[1] == "pps" && clidoc.Decimals(f[:1])
	case "Root delay", "Root dispersion":
		return f[1] == "ms" && clidoc.Decimals(f[:1])
	case "System poll interval":
		return f[1] == "s" && clidoc.Uint(f[0]).OK
	default:
		return false
	}
}

var clockOffset = regexp.MustCompile(`^([-+]?\d+(?:\.\d+)?) ms$`)

func decodeNTP(doc *clidoc.Doc, st *state) {
	n := &st.dev.System.NTP
	for _, l := range doc.Lines {
		key, val, ok := clidoc.Label(strings.TrimSpace(l.Text))
		if !ok {
			continue
		}
		switch key {
		case "Clock status", "Clock stratum", "System peer", "Clock offset":
			if !readStatus(n, key, val) {
				doc.RejectNTP(n, &l)
				return
			}
		default:
			if !ntpStatusField(key, val, st.loc) {
				continue
			}
		}
		doc.Mark(l)
	}
	if n.State == "" {
		doc.Issue(clidoc.IssueValue, nil)
	}
	doc.CheckNTP(n)
}

func readStatus(n *swtele.NTPStatus, key, val string) bool {
	switch key {
	case "Clock status":
		if n.State != "" {
			return false
		}
		switch val {
		case "synchronized":
			n.State = swtele.NTPSynchronized
		case "unsynchronized", "not synchronized":
			n.State = swtele.NTPUnsynchronized
		default:
			return false
		}
	case "Clock stratum":
		if n.Stratum.OK {
			return false
		}
		n.Stratum = clidoc.Stratum(val)
		return n.Stratum.OK
	case "System peer":
		if _, err := netip.ParseAddr(val); err != nil || n.Reference != "" {
			return false
		}
		n.Reference = val
	case "Clock offset":
		m := clockOffset.FindStringSubmatch(val)
		if m == nil || n.OffsetMS.OK {
			return false
		}
		n.OffsetMS = clidoc.Float(m[1])
		return n.OffsetMS.OK
	default:
		return false
	}
	return true
}

var sessionSource = regexp.MustCompile(`^(?:\[([1-5]+)\])?([0-9a-fA-F.:]+)$`)
var sessionTime = regexp.MustCompile(`^(?:-|[0-9]+[dhms]?)$`)

func decodeNTPSessions(doc *clidoc.Doc, st *state) {
	n := &st.dev.System.NTP
	count := 0
	header := false
	total := false
	for _, l := range doc.Lines {
		s := strings.TrimSpace(l.Text)
		f := strings.Fields(s)
		switch {
		case strings.Join(f, " ") == "source reference stra reach poll now offset delay disper":
			if header {
				doc.RejectNTP(n, &l)
				return
			}
			header = true
		case len(s) > 0 && strings.Trim(s, "*") == "", s == "Notes: 1 source(master), 2 source(peer), 3 selected, 4 candidate, 5 configured.":
		case strings.HasPrefix(s, "Total sessions:"):
			if total {
				doc.RejectNTP(n, &l)
				return
			}
			total = true
			continue
		case header && len(f) == 9:
			peer, ok := sessionPeer(f)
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
	doc.CheckCount("Total sessions", count)
	if !header || !total {
		doc.Issue(clidoc.IssueValue, nil)
	}
	doc.CheckNTP(n)
}

func sessionPeer(fields []string) (swtele.NTPPeer, bool) {
	var p swtele.NTPPeer
	m := sessionSource.FindStringSubmatch(fields[0])
	if m == nil {
		return p, false
	}
	for i := 1; i < len(m[1]); i++ {
		if m[1][i] <= m[1][i-1] {
			return p, false
		}
	}
	if _, err := netip.ParseAddr(m[2]); err != nil {
		return p, false
	}
	if _, err := netip.ParseAddr(fields[1]); err != nil && fields[1] != "INIT" {
		return p, false
	}
	stratum := clidoc.Stratum(fields[2])
	reach, err := strconv.ParseUint(fields[3], 10, 8)
	if !stratum.OK || err != nil || !clidoc.Uint(fields[4]).OK || !sessionTime.MatchString(fields[5]) || !clidoc.Decimals(fields[6:]) {
		return p, false
	}
	return swtele.NTPPeer{Address: m[2], Selected: swtele.Some(strings.Contains(m[1], "3")), Stratum: stratum, Reachable: swtele.Some(reach > 0)}, true
}
