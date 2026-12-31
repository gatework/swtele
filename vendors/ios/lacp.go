package ios

import (
	"regexp"
	"strings"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors/internal/clidoc"
)

var (
	lacpGroup  = regexp.MustCompile(`(?i)^Channel group (\d+)(?: neighbors?)?$`)
	lacpHeader = regexp.MustCompile(`(?i)^(?:Flags: .*|[AFP] - Device .*|LACP port Admin Oper Port Port|Port Flags State Priority Key Key Number State|Partner Partner|Port System ID Port Number Age Flags|Port Admin Oper Port|Priority Key Key State)$`)
	lacpIndex  = regexp.MustCompile(`(?i)^0x[0-9a-f]{1,4}$`)
	lacpID     = regexp.MustCompile(`(?i)^([0-9a-f]{1,4}),([0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4})$`)
)

type lacpDetail struct {
	id, index string
	flags     swtele.LACPFlags
}

func (d *lacpDetail) local(f []string, selected bool) bool {
	if len(f) != 8 || !lacpIndex.MatchString(f[6]) || selected != strings.EqualFold(f[2], "bndl") || d.index != "" {
		return false
	}
	d.index = f[6]
	var ok bool
	d.flags, ok = clidoc.LACPState(f[7])
	return ok
}

func (d *lacpDetail) remote(f []string) bool {
	if len(f) != 5 {
		return false
	}
	if parts := lacpID.FindStringSubmatch(f[1]); parts != nil {
		if d.index != "" || !lacpIndex.MatchString(f[2]) {
			return false
		}
		d.id, d.index = "0x"+parts[1]+","+parts[2], f[2]
		return true
	}
	if d.index == "" || d.flags != "" || !clidoc.Int(f[1]).OK {
		return false
	}
	var ok bool
	d.flags, ok = clidoc.LACPState(f[4])
	return ok
}

// Match neighbor identity and state by member name, never by table position.
func decodeLACP(doc *clidoc.Doc, st *state) {
	neighbor := doc.Command == "show lacp neighbor"
	var group *swtele.Aggregate
	rows := map[*swtele.AggMember]*lacpDetail{}
	valid := true
	for _, l := range doc.Lines {
		fields := strings.Fields(l.Text)
		text := strings.Join(fields, " ")
		switch {
		case text == "" || clidoc.Rule(text) || lacpHeader.MatchString(text):
		case lacpGroup.MatchString(text):
			group = st.dev.Aggregate("Po" + lacpGroup.FindStringSubmatch(text)[1])
			if group == nil || group.Mode != swtele.AggLACP {
				valid = false
			}
		default:
			m := clidoc.LACPMember(group, longName(fields[0]))
			if m == nil {
				valid = false
				continue
			}
			if rows[m] == nil {
				rows[m] = &lacpDetail{}
			}
			if neighbor && !rows[m].remote(fields) || !neighbor && !rows[m].local(fields, m.Selected) {
				valid = false
				continue
			}
		}
		doc.Mark(l)
	}
	for _, r := range rows {
		if r.flags == "" {
			valid = false
		}
	}
	if !valid || len(rows) == 0 {
		doc.Issue(clidoc.IssueMismatch, nil)
		return
	}
	for m, r := range rows {
		if neighbor {
			m.PartnerID, m.PartnerPort, m.PartnerFlags = r.id, r.index, r.flags
		} else {
			m.LocalPort, m.Flags = r.index, r.flags
		}
	}
}
