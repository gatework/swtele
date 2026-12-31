package clidoc

import (
	"regexp"
	"strings"

	"github.com/gatework/netops/v2/set"
	"github.com/gatework/swtele"
)

// VLANList requires an explicit, bounded list. None is different from omission.
func VLANList(text string) (*set.Set[int], bool) {
	if strings.EqualFold(text, "none") {
		return &set.Set[int]{}, true
	}
	s, err := set.Parse[int](text)
	if err != nil || s.IsEmpty() {
		return nil, false
	}
	for r := range s.All() {
		if r.Min < 1 || r.Max > 4094 {
			return nil, false
		}
	}
	return &s, true
}

var (
	mstCount = regexp.MustCompile(`(?i)^Revision:?\s+\d+\s+Instances Configured:?\s+(\d+)$`)
	mstInfo  = regexp.MustCompile(`(?i)^(?:(?:Format selector|Region name|Revision level|Configuration digest)\s*:.*|Name:?\s+\[.*\])$`)
)

type mstMap struct {
	header bool
	count  swtele.Opt[int]
	ids    map[int]bool
	vlans  set.Set[int]
	rows   []swtele.STPInstance
}

func (m *mstMap) read(text string) bool {
	switch {
	case text == "" || Rule(text):
		return true
	case !m.header && strings.EqualFold(text, "Instance VLANs Mapped"):
		m.header = true
		return true
	case !m.header && mstInfo.MatchString(text):
		return true
	case !m.header:
		if parts := mstCount.FindStringSubmatch(text); parts != nil && !m.count.OK {
			m.count = Int(parts[1])
			return m.count.OK
		}
		return false
	}
	cols := Fields(text, 2)
	if len(cols) != 2 {
		return false
	}
	id := Int(cols[0])
	vlans, ok := VLANList(strings.ReplaceAll(cols[1], " to ", "-"))
	if !id.OK || id.V < 0 || id.V > 4094 || m.ids[id.V] || !ok || vlans.Overlaps(m.vlans) {
		return false
	}
	m.ids[id.V] = true
	m.vlans = m.vlans.Union(*vlans)
	m.rows = append(m.rows, swtele.STPInstance{ID: id.V, VLANs: *vlans})
	return true
}

// MSTConfiguration decodes only the effective region table. A duplicate
// instance, overlapping assignment or incomplete table invalidates the map.
func (d *Doc) MSTConfiguration(stp *swtele.STP, requireOper bool) {
	m := mstMap{ids: make(map[int]bool)}
	valid := true
	for _, l := range d.Lines {
		text := strings.Join(strings.Fields(l.Text), " ")
		if text == "Oper Configuration" && requireOper && !m.header {
			requireOper = false
		} else if !m.read(text) {
			valid = false
			continue
		}
		d.Mark(l)
	}
	if !valid || requireOper || len(m.rows) == 0 || m.count.Or(len(m.rows)) != len(m.rows) {
		d.Issue(IssueMismatch, nil)
		return
	}
	stp.Instances = m.rows
}

// TreeRows stages the operational port table so a duplicate or a mixture
// of incompatible scopes cannot establish a forwarding state.
type TreeRows struct {
	mode string
	seen map[treeKey]bool
	rows []swtele.STPPort
}

type treeKey struct {
	port string
	id   int
}

// Add binds a port to exactly one instance or one VLAN.
func (r *TreeRows) Add(mode string, id int, p swtele.STPPort) bool {
	if id < 0 || id > 4094 || mode != "mstp" && id == 0 || p.State == "" {
		return false
	}
	if r.seen == nil {
		r.seen, r.mode = map[treeKey]bool{}, mode
	}
	key := treeKey{port: swtele.InterfaceKey(p.Port), id: id}
	if r.mode != mode || key.port == "" || r.seen[key] {
		return false
	}
	r.seen[key] = true
	if mode == "mstp" {
		p.Instance = swtele.Some(id)
	} else {
		p.VLAN = swtele.Some(id)
	}
	r.rows = append(r.rows, p)
	return true
}

// Commit retains explicit global protection rows recorded independently.
func (r *TreeRows) Commit(d *Doc, stp *swtele.STP, valid bool) {
	if !valid || len(r.rows) == 0 || !stp.Enabled.Or(true) || stp.Mode != "" && stp.Mode != r.mode {
		d.Issue(IssueMismatch, nil)
		return
	}
	stp.Mode, stp.Enabled = r.mode, swtele.Some(true)
	stp.Ports = append(stp.Ports, r.rows...)
}
