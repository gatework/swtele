package ios

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors/internal/clidoc"
)

func decodeClock(doc *clidoc.Doc, st *state) { clidoc.CiscoClock(doc, &st.dev.System, st.loc) }

var ntpStatus = regexp.MustCompile(`^Clock is (synchronized|unsynchronized), stratum (\d+), (?:reference is (\S+)|no reference clock)$`)

const ntpDecimal = `[-+]?\d+(?:\.\d+)?`

var ntpOffset = regexp.MustCompile(`^clock offset is (` + ntpDecimal + `) msec, root delay is (` + ntpDecimal + `) msec$`)

var ntpAux = regexp.MustCompile(`^(?:nominal freq is ` + ntpDecimal + ` Hz, actual freq is ` + ntpDecimal + ` Hz, precision is \d+\*\*-?\d+` +
	`|ntp uptime is \d+ \(\d+/\d+ of seconds\), resolution is \d+` +
	`|reference time is [[:xdigit:]]{8}\.[[:xdigit:]]{8} \(\d{1,2}:\d{2}:\d{2}(?:\.\d+)? \S+ [A-Za-z]{3} [A-Za-z]{3} +\d{1,2} \d{4}\)` +
	`|root dispersion is ` + ntpDecimal + ` msec, peer dispersion is ` + ntpDecimal + ` msec` +
	`|loopfilter state is '[A-Z_]+' \([A-Za-z ]+ Loop\), drift is ` + ntpDecimal + ` s/s` +
	`|system poll interval is \d+, last update was \d+ sec ago\.)$`)

func decodeNTP(doc *clidoc.Doc, st *state) {
	n := &st.dev.System.NTP
	for _, l := range doc.Lines {
		s := strings.TrimSpace(l.Text)
		if m := ntpStatus.FindStringSubmatch(s); m != nil {
			v := clidoc.Stratum(m[2])
			_, err := netip.ParseAddr(m[3])
			noRef := m[1] == "unsynchronized" && (m[3] == "" || m[3] == ".INIT.")
			if !v.OK || n.State != "" || err != nil && !noRef {
				doc.RejectNTP(n, &l)
				return
			}
			n.Stratum = v
			n.Reference = m[3]
			n.State = swtele.NTPState(m[1])
			doc.Mark(l)
		} else if m := ntpOffset.FindStringSubmatch(s); m != nil {
			offset := clidoc.Float(m[1])
			if n.OffsetMS.OK || !offset.OK || !clidoc.Float(m[2]).OK {
				doc.RejectNTP(n, &l)
				return
			}
			n.OffsetMS = offset
			doc.Mark(l)
		} else if ntpAux.MatchString(s) {
			doc.Mark(l)
		}
	}
	if n.State == "" {
		doc.Issue(clidoc.IssueValue, nil)
	}
	doc.CheckNTP(n)
}

func decodeNTPAssociations(doc *clidoc.Doc, st *state) {
	header := false
	for _, l := range doc.Lines {
		s := strings.TrimSpace(l.Text)
		f := strings.Fields(s)
		switch {
		case strings.Join(f, " ") == "address ref clock st when poll reach delay offset disp":
			if header {
				doc.RejectNTP(&st.dev.System.NTP, &l)
				return
			}
			header = true
		case s == "* sys.peer, # selected, + candidate, - outlyer, x falseticker, ~ configured":
		case header && len(f) == 9:
			address := f[0]
			if strings.IndexByte("*#+-x", address[0]) >= 0 {
				address = address[1:]
			}
			address = strings.TrimPrefix(address, "~")
			if _, err := netip.ParseAddr(address); err != nil {
				continue
			}
			stratum := clidoc.Stratum(f[2])
			reach, e := strconv.ParseUint(f[5], 8, 8)
			if !stratum.OK || e != nil || !clidoc.Uint(f[4]).OK {
				continue
			}
			if !clidoc.Decimals(f[6:]) {
				continue
			}
			st.dev.System.NTP.Peers = append(st.dev.System.NTP.Peers, swtele.NTPPeer{Address: address, Stratum: stratum, Reachable: swtele.Some(reach > 0), Selected: swtele.Some(strings.HasPrefix(f[0], "*"))})
		default:
			continue
		}
		doc.Mark(l)
	}
	if !header {
		doc.Issue(clidoc.IssueValue, nil)
	}
	doc.CheckNTP(&st.dev.System.NTP)
}
