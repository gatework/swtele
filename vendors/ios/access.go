package ios

import (
	"regexp"
	"strings"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors/internal/clidoc"
)

var (
	sessionPort = regexp.MustCompile(`^(FastEthernet|GigabitEthernet|TenGigabitEthernet|TwentyFiveGigE|FortyGigabitEthernet|HundredGigE)[0-9]+(/[0-9]+){1,3}$`)
	sessionID   = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
)

// decodeAccess accepts only the classic Auth Manager summary. A mixed or
// truncated table must not attest to selected rows. Publish atomically.
func decodeAccess(doc *clidoc.Doc, st *state) {
	type endpoint struct {
		port string
		mac  swtele.MAC
	}
	seen := make(map[endpoint]bool)
	ids := make(map[string]bool)
	sessions := make(map[string]swtele.AccessSummary)
	header := false
	for _, line := range doc.Lines {
		fields := strings.Fields(line.Text)
		doc.Mark(line)
		if len(fields) == 0 {
			continue
		}
		if !header && strings.Join(fields, " ") == "Interface MAC Address Method Domain Status Session ID" {
			header = true
			continue
		}
		if !header || len(fields) != 7 || !sessionID.MatchString(fields[6]) ||
			(fields[2] != "dot1x" && fields[2] != "mab") || (fields[3] != "DATA" && fields[3] != "VOICE") {
			doc.Issue(clidoc.IssueValue, &line)
			return
		}
		name := longName(fields[0])
		mac, err := swtele.ParseMAC(fields[1])
		key := swtele.InterfaceKey(name)
		id := strings.ToLower(fields[6])
		e := endpoint{key, mac}
		if err != nil || mac.IsZero() || mac.Multicast() || !sessionPort.MatchString(name) || kindOf(name) != swtele.KindPhysical || seen[e] || ids[id] {
			doc.Issue(clidoc.IssueValue, &line)
			return
		}
		seen[e], ids[id] = true, true
		a := sessions[key]
		switch fields[4] + " " + fields[5] {
		case "Authz Success":
			if fields[2] == "dot1x" {
				a.Dot1XAuthorized++
			} else {
				a.MACAuthorized++
			}
		case "Authc Failed", "Authz Failed":
			a.Failed++
		case "Authc Success":
			a.Pending++
		default:
			doc.Issue(clidoc.IssueValue, &line)
			return
		}
		sessions[key] = a
	}
	if !header || st.dev.AccessSessions != nil {
		doc.Issue(clidoc.IssueValue, nil)
		return
	}
	st.dev.AccessSessions = sessions
}
