package comware

import (
	"regexp"
	"strings"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors/internal/clidoc"
)

var stpBriefRow = regexp.MustCompile(`^(\d+) ([A-Za-z][-A-Za-z0-9/]+) (ALTE|BACK|ROOT|DESI|MAST|DISA) (FORWARDING|DISCARDING|LEARNING|DISABLED) (\S+)$`)

func decodeSTPBrief(doc *clidoc.Doc, st *state) {
	var rows clidoc.TreeRows
	mode, valid := "", true
	for _, l := range doc.Lines {
		text := strings.Join(strings.Fields(l.Text), " ")
		switch text {
		case "", "MST ID Port Role STP State Protection", "VLAN ID Port Role STP State Protection":
			if text != "" {
				mode = "mstp"
				if strings.HasPrefix(text, "VLAN") {
					mode = "pvst"
				}
			}
		default:
			m := stpBriefRow.FindStringSubmatch(text)
			if m == nil || mode == "" || !rows.Add(mode, clidoc.Int(m[1]).Or(-1), swtele.STPPort{
				Port: longName(m[2]), Role: m[3], State: strings.ToLower(m[4]),
			}) {
				valid = false
				continue
			}
		}
		doc.Mark(l)
	}
	rows.Commit(doc, &st.dev.L2.STP, valid)
}

func decodeMSTConfiguration(doc *clidoc.Doc, st *state) {
	doc.MSTConfiguration(&st.dev.L2.STP, true)
}
