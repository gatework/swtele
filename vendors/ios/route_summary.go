package ios

import (
	"regexp"
	"strings"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors/internal/clidoc"
)

func decodeVRFs(doc *clidoc.Doc, st *state) {
	header := false
	for _, l := range doc.Lines {
		s := strings.TrimSpace(l.Text)
		if strings.Join(strings.Fields(s), " ") == "Name Default RD Protocols Interfaces" {
			header = true
			doc.Mark(l)
			continue
		}
		n := strings.Fields(strings.Replace(s, "<not set>", "-", 1))
		if !header || len(n) < 3 || len(n) > 4 {
			continue
		}
		if n[2] != "ipv4" && n[2] != "ipv6" && n[2] != "ipv4,ipv6" {
			continue
		}
		rd, ok := clidoc.RouteDistinguisher(n[1])
		if !ok {
			continue
		}
		st.dev.L3.VRFs = append(st.dev.L3.VRFs, swtele.VRF{Name: n[0], Distinguisher: rd, Families: strings.Split(n[2], ",")})
		doc.Mark(l)
	}
	if !header {
		doc.Issue(clidoc.IssueValue, nil)
	}
}

var v4SummaryName = regexp.MustCompile(`^IP routing table name is (\S+) \(0x[0-9A-Fa-f]+\)$`)
var v6SummaryName = regexp.MustCompile(`^IPv6 routing table name is ([^ (]+)\(\d+\) global scope - (\d+) entries$`)
var summaryDetails = regexp.MustCompile(`^(?:(?:IPv6 routing table \S+|IP routing table) maximum-paths is \d+|Intra-area: +\d+ +Inter-area: +\d+ +External-1: +\d+ +External-2: +\d+|NSSA External-1: +\d+ +NSSA External-2: +\d+|(?:Internal: +\d+ +External: +\d+|External: +\d+ +Internal: +\d+) +Local: +\d+|internal +\d+ +\d+)$`)
var summaryLength = regexp.MustCompile(`^/([0-9]+):\s*(\d+)$`)

func decodeRouteSummary(doc *clidoc.Doc, st *state) {
	summary := swtele.RouteSummary{Family: "ipv4"}
	columns := "Route Source Networks Subnets Replicates Overhead Memory (bytes)"
	v6 := strings.HasPrefix(doc.Command, "show ipv6 ")
	if v6 {
		summary.Family = "ipv6"
		columns = "Route Source Networks Overhead Memory (bytes)"
	}
	header, lengths, total := false, false, false
	for _, l := range doc.Lines {
		s := strings.TrimSpace(l.Text)
		f := strings.Fields(s)
		switch {
		case !v6 && v4SummaryName.MatchString(s):
			summary.VRF = v4SummaryName.FindStringSubmatch(s)[1]
		case v6 && v6SummaryName.MatchString(s):
			m := v6SummaryName.FindStringSubmatch(s)
			summary.VRF = m[1]
			summary.Routes = clidoc.Uint(m[2])
			if !summary.Routes.OK {
				continue
			}
		case strings.Join(f, " ") == columns:
			header = true
		case summaryDetails.MatchString(s):
		case s == "Number of prefixes:" && v6:
			lengths = true
		case lengths && summaryLength.MatchString(s):
			if !validSummaryLength(s) {
				continue
			}
		case header && len(f) >= 4:
			if !recordSummarySource(&summary, f, v6) {
				continue
			}
			total = total || strings.EqualFold(f[0], "total")
		default:
			continue
		}
		doc.Mark(l)
	}
	if !header || !total || summary.VRF == "" {
		doc.Issue(clidoc.IssueValue, nil)
	}
	if header && total {
		st.dev.L3.Summaries = append(st.dev.L3.Summaries, summary)
	}
}

func recordSummarySource(summary *swtele.RouteSummary, fields []string, v6 bool) bool {
	n := 5
	if v6 {
		n = 3
	}
	switch strings.ToLower(fields[0]) {
	case "bgp", "ospf", "eigrp":
		n++
	case "total", "connected", "static", "local", "rip":
	default:
		return false
	}
	if len(fields) != n+1 {
		return false
	}
	for _, v := range fields[1:] {
		if !clidoc.Uint(v).OK {
			return false
		}
	}
	offset := 1
	source := strings.ToLower(fields[0])
	if source == "bgp" || source == "ospf" || source == "eigrp" {
		source += " " + fields[1]
		offset = 2
	}
	row := swtele.RouteProtocolCounts{Networks: clidoc.Uint(fields[offset])}
	if !v6 {
		row.Subnets = clidoc.Uint(fields[offset+1])
	}
	if source == "total" {
		summary.Networks, summary.Subnets = row.Networks, row.Subnets
	} else {
		if summary.Protocols == nil {
			summary.Protocols = make(map[string]swtele.RouteProtocolCounts)
		}
		summary.Protocols[source] = row
	}
	return true
}

func validSummaryLength(line string) bool {
	m := summaryLength.FindStringSubmatch(line)
	return m != nil && clidoc.Int(m[1]).Or(129) <= 128 && clidoc.Uint(m[2]).OK
}
