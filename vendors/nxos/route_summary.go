package nxos

import (
	"regexp"
	"strings"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors/internal/clidoc"
)

func decodeVRFs(doc *clidoc.Doc, st *state) {
	header := false
	for _, l := range doc.Lines {
		f := strings.Fields(l.Text)
		if strings.Join(f, " ") == "VRF-Name VRF-ID State Reason" {
			header = true
			doc.Mark(l)
			continue
		}
		if !header || len(f) < 4 {
			continue
		}
		id := clidoc.Int(f[1])
		if !id.OK || id.V < 0 || f[2] != "Up" && f[2] != "Down" {
			continue
		}
		st.dev.L3.VRFs = append(st.dev.L3.VRFs, swtele.VRF{Name: f[0], ID: id, State: strings.ToLower(f[2])})
		doc.Mark(l)
	}
	if !header {
		doc.Issue(clidoc.IssueValue, nil)
	}
}

var summaryProtocols = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9_-]*)\s*:\s*(\d+)(?:\s+(?:None|([A-Za-z][A-Za-z0-9_-]*)\s*:\s*(\d+)))?$`)
var summaryLengths = regexp.MustCompile(`/([0-9]{1,3})\s*:\s*([0-9]+)`)

func decodeRouteSummary(doc *clidoc.Doc, st *state) {
	_, blocks := doc.Blocks(func(s string) bool { return routeVRF.MatchString(strings.TrimSpace(s)) })
	if len(blocks) == 0 {
		doc.Issue(clidoc.IssueValue, nil)
	}
	for _, b := range blocks {
		head := routeVRF.FindStringSubmatch(strings.TrimSpace(b[0].Text))
		family := "ipv4"
		bits := 32
		if strings.HasPrefix(doc.Command, "show ipv6 ") {
			family = "ipv6"
			bits = 128
		}
		if (family == "ipv6") != (head[1] == "IPv6 Routing") {
			continue
		}
		summary := swtele.RouteSummary{VRF: head[2], Family: family}
		doc.Mark(b[0])
		section := ""
		for _, l := range b[1:] {
			s := strings.TrimSpace(l.Text)
			k, v, _ := clidoc.Label(s)
			switch {
			case k == "Total number of routes" || k == "Total number of paths" || k == "Total number of multicast paths":
				n := clidoc.Uint(v)
				if !n.OK {
					continue
				}
				switch k {
				case "Total number of routes":
					summary.Routes = n
				case "Total number of paths":
					summary.Paths = n
				case "Total number of multicast paths":
					summary.MulticastPaths = n
				}
			case s == "Unicast paths:":
			case strings.Join(strings.Fields(s), " ") == "Best paths per protocol: Backup paths per protocol:":
				section = "protocols"
			case s == "Number of routes per mask-length:":
				section = "lengths"
			case section == "protocols" && recordProtocolCounts(&summary, s):
			case section == "lengths":
				if !validSummaryLengths(s, bits) {
					continue
				}
			default:
				continue
			}
			doc.Mark(l)
		}
		if !summary.Routes.OK || !summary.Paths.OK {
			doc.Issue(clidoc.IssueValue, &b[0])
		}
		st.dev.L3.Summaries = append(st.dev.L3.Summaries, summary)
	}
}

func validSummaryLengths(line string, bits int) bool {
	parts := summaryLengths.FindAllStringSubmatch(line, -1)
	if len(parts) == 0 || strings.TrimSpace(summaryLengths.ReplaceAllString(line, "")) != "" {
		return false
	}
	for _, m := range parts {
		if n := clidoc.Int(m[1]); !n.OK || n.V > bits || !clidoc.Uint(m[2]).OK {
			return false
		}
	}
	return true
}

func recordProtocolCounts(summary *swtele.RouteSummary, line string) bool {
	m := summaryProtocols.FindStringSubmatch(line)
	if m == nil {
		return false
	}
	best, backup := clidoc.Uint(m[2]), clidoc.Uint(m[4])
	if !best.OK || m[3] != "" && !backup.OK {
		return false
	}
	if summary.Protocols == nil {
		summary.Protocols = make(map[string]swtele.RouteProtocolCounts)
	}
	counts := summary.Protocols[m[1]]
	counts.BestPaths = best
	summary.Protocols[m[1]] = counts
	if backup.OK {
		counts = summary.Protocols[m[3]]
		counts.BackupPaths = backup
		summary.Protocols[m[3]] = counts
	}
	return true
}
