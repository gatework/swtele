package nxos

import (
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/gatework/netops/parse"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors/internal/clidoc"
)

var (
	arpLegend  = regexp.MustCompile(`^(?:Flags:|\s+[*+#D] - |\s+(?:CP|PS|RO) - )`)
	arpScope   = regexp.MustCompile(`^IP ARP Table for (?:context|VRF) ("[^"]+"|[^"\s]+)$`)
	arpHead    = regexp.MustCompile(`^Address\s+Age\s+MAC Address\s+Interface`)
	arpRow     = regexp.MustCompile(`^(\d+\.\d+\.\d+\.\d+)\s+(\S+)\s+(\S+)\s+(\S+)(?:\s+(.*))?$`)
	arpSeconds = regexp.MustCompile(`^\d+(?:\.\d+)?$`)
)

func decodeARP(doc *clidoc.Doc, st *state) {
	pre, blocks := doc.Blocks(func(s string) bool { return strings.HasPrefix(strings.TrimSpace(s), "IP ARP Table") })
	decodeARPSection(doc, st, "", pre)
	for _, block := range blocks {
		header := arpScope.FindStringSubmatch(strings.TrimSpace(block[0].Text))
		if header == nil {
			continue // An unrecognized scope must not inherit the preceding VRF.
		}
		doc.Mark(block[0])
		vrf := strings.Trim(header[1], `"`)
		decodeARPSection(doc, st, vrf, block[1:])
	}
}

func decodeARPSection(doc *clidoc.Doc, st *state, vrf string, lines []parse.Line) {
	start := len(st.dev.L3.ARP)
	for _, l := range lines {
		text := strings.TrimSpace(l.Text)
		if blank(text) || arpLegend.MatchString(l.Text) || arpHead.MatchString(text) {
			doc.Mark(l)
			continue
		}
		m := arpRow.FindStringSubmatch(text)
		if m == nil {
			continue
		}
		doc.Mark(l)
		e, ok := arpEntry(m)
		if !ok {
			doc.Issue(clidoc.IssueValue, &l)
			continue
		}
		e.VRF = vrf
		st.dev.L3.ARP = append(st.dev.L3.ARP, e)
	}
	doc.CheckSectionCount(lines, "Total number of entries", len(st.dev.L3.ARP)-start)
}

func arpEntry(m []string) (swtele.ARPEntry, bool) {
	e := swtele.ARPEntry{Interface: longName(m[4]), Kind: strings.TrimSpace(m[5])}
	ip, err := netip.ParseAddr(m[1])
	if err != nil || !ip.Is4() {
		return e, false
	}
	e.IP = ip
	if !clidoc.Null(m[2]) {
		e.Age = arpAge(m[2])
		if !e.Age.OK {
			return e, false
		}
	}
	e.Incomplete = strings.EqualFold(m[3], "incomplete")
	if !e.Incomplete {
		e.MAC, err = swtele.ParseMAC(m[3])
		if err != nil || e.MAC.IsZero() {
			return e, false
		}
	}
	if id, ok := strings.CutPrefix(e.Interface, "Vlan"); ok {
		e.VLAN = clidoc.Int(id).Or(0)
		if e.VLAN < 1 || e.VLAN > 4094 {
			return e, false
		}
	}
	return e, !clidoc.Null(e.Interface)
}

// arpAge parses "00:02:50" or the fractional seconds some releases print.
func arpAge(s string) swtele.Opt[time.Duration] {
	if strings.Contains(s, ":") {
		return clidoc.Duration(s)
	}
	if !arpSeconds.MatchString(s) {
		return swtele.Opt[time.Duration]{}
	}
	if d, err := time.ParseDuration(s + "s"); err == nil {
		return swtele.Some(d)
	}
	return swtele.Opt[time.Duration]{}
}
