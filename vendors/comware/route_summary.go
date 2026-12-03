package comware

import (
	"regexp"
	"slices"
	"strings"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors/internal/clidoc"
)

var prefixTotals = regexp.MustCompile(`^Total prefixes:\s*(\d+)\s+Active prefixes:\s*(\d+)$`)
var statsProtocol = regexp.MustCompile(`^(?:DIRECT|STATIC|RIP|RIPng|OSPF|OSPFv3|IS-IS|IS-ISv6|LISP|BGP|BGP4\+|EIGRP|UNR|GUARD|SRv6|Total)$`)

func decodeRouteSummary(doc *clidoc.Doc, st *state) {
	summary := swtele.RouteSummary{Family: "ipv4"}
	if strings.HasPrefix(doc.Command, "display ipv6 ") {
		summary.Family = "ipv6"
	}
	header, total := false, false
	var routes, active uint64
	for _, l := range doc.Lines {
		s := strings.TrimSpace(l.Text)
		f := strings.Fields(s)
		switch {
		case s == "ROUTE6 is not configured." && summary.Family == "ipv6":
			summary.Configured = swtele.Some(false)
			st.dev.L3.Summaries = append(st.dev.L3.Summaries, summary)
			doc.Mark(l)
			return
		case prefixTotals.MatchString(s):
			m := prefixTotals.FindStringSubmatch(s)
			summary.Prefixes = clidoc.Uint(m[1])
			summary.ActivePrefixes = clidoc.Uint(m[2])
			if !summary.Prefixes.OK || !summary.ActivePrefixes.OK || summary.ActivePrefixes.V > summary.Prefixes.V {
				continue
			}
		case strings.EqualFold(strings.Join(f, " "), "Proto routes active added deleted") || strings.EqualFold(strings.Join(f, " "), "Proto route active added deleted"):
			header = true
		case header && len(f) == 5 && statsProtocol.MatchString(f[0]):
			a, b := clidoc.Uint(f[1]), clidoc.Uint(f[2])
			if !a.OK || !b.OK || !clidoc.Uint(f[3]).OK || !clidoc.Uint(f[4]).OK {
				continue
			}
			if f[0] == "Total" {
				summary.Routes, summary.Active = a, b
				total = true
			} else {
				if summary.Protocols == nil {
					summary.Protocols = make(map[string]swtele.RouteProtocolCounts)
				}
				summary.Protocols[strings.ToLower(f[0])] = swtele.RouteProtocolCounts{Routes: a, Active: b}
				routes += a.V
				active += b.V
			}
		default:
			continue
		}
		doc.Mark(l)
	}
	if !header || !total {
		doc.Issue(clidoc.IssueValue, nil)
	} else if routes != summary.Routes.V || active != summary.Active.V {
		doc.Issue(clidoc.IssueMismatch, nil)
	}
	if total {
		st.dev.L3.Summaries = append(st.dev.L3.Summaries, summary)
	}
}

func decodeVRFs(doc *clidoc.Doc, st *state) {
	header := ""
	total, v4, v6 := 0, 0, 0
	for _, l := range doc.Lines {
		s := strings.TrimSpace(l.Text)
		f := strings.Fields(s)
		switch {
		case s == "L3VPN is not configured.":
			doc.Mark(l)
			return
		case strings.EqualFold(strings.Join(f, " "), "VPN-Instance Name RD Create time"):
			header = "basic"
		case strings.EqualFold(strings.Join(f, " "), "VPN-Instance Name RD Address family Create time"):
			header = "family"
		case len(f) >= 4 && header != "":
			vrf, ok := parseVRF(f, header == "family", st)
			if !ok {
				continue
			}
			st.dev.L3.VRFs = append(st.dev.L3.VRFs, vrf)
			total++
			if slices.Contains(vrf.Families, "ipv4") {
				v4++
			}
			if slices.Contains(vrf.Families, "ipv6") {
				v6++
			}
		default:
			continue
		}
		doc.Mark(l)
	}
	doc.CheckCount("Total VPN-Instances configured", total)
	doc.CheckCount("Total IPv4 VPN-Instances configured", v4)
	doc.CheckCount("Total IPv6 VPN-Instances configured", v6)
	if header == "" {
		doc.Issue(clidoc.IssueValue, nil)
	}
}

func parseVRF(fields []string, families bool, st *state) (swtele.VRF, bool) {
	var vrf swtele.VRF
	if (!families && len(fields) != 4) || (families && len(fields) < 5) {
		return vrf, false
	}
	rd, ok := clidoc.RouteDistinguisher(fields[1])
	if !ok {
		return vrf, false
	}
	stamp := strings.Join(fields[len(fields)-2:], " ")
	if !clidoc.ClockTime("2006/01/02 15:04:05", stamp, st.loc).OK {
		return vrf, false
	}
	if families {
		for v := range strings.SplitSeq(strings.ToLower(strings.Join(fields[2:len(fields)-2], "")), ",") {
			switch v {
			case "ipv4", "ipv6", "evpn":
				vrf.Families = append(vrf.Families, v)
			case "n/a":
			default:
				return vrf, false
			}
		}
	}
	vrf.Name, vrf.Distinguisher = fields[0], rd
	return vrf, true
}
