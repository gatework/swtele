package path

import (
	"slices"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
)

// indexEdges keeps each cable in Relations and presents selected members of
// the same pair of aggregates as one logical hop in each tracing direction.
func (m *AccessMap) indexEdges(l *ledger.Ledger, links []Segment) {
	type bundle struct {
		from, to                    Terminal
		evidence, carriage, reverse string
		confirmed                   bool
	}
	groups := make(map[bundle]int)
	add := func(s Segment) {
		local, remote := selectedGroup(l, s.From), selectedGroup(l, s.To)
		if !traversable(s) || local == "" || remote == "" {
			m.edges[s.From.Node] = append(m.edges[s.From.Node], s)
			return
		}
		member := s.From.Port + " ↔ " + s.To.Port
		s.From.Port, s.To.Port = local, remote
		key := bundle{s.From, s.To, s.Evidence, s.Carriage, s.ReverseCarriage, s.Confirmed}
		edges := m.edges[s.From.Node]
		if pos, ok := groups[key]; ok {
			if !slices.Contains(edges[pos].Members, member) {
				edges[pos].Members = append(edges[pos].Members, member)
			}
			return
		}
		groups[key] = len(edges)
		s.Members = []string{member}
		m.edges[s.From.Node] = append(edges, s)
	}
	for _, s := range links {
		add(s)
		s.From, s.To = s.To, s.From
		s.Carriage, s.ReverseCarriage = s.ReverseCarriage, s.Carriage
		add(s)
	}
}

func selectedGroup(l *ledger.Ledger, end Terminal) string {
	d := l.Device(end.Node)
	if d == nil {
		return ""
	}
	i := d.Interfaces.Get(end.Port)
	if i == nil || i.Aggregate == "" {
		return ""
	}
	if a, selected, known := memberStatus(d, i); known && selected {
		return a.Name
	}
	return ""
}

// Interface.Aggregate identifies membership even when the port is suspended.
// Forwarding needs an explicit selection from the member table.
func memberStatus(d *swtele.Device, i *swtele.Interface) (a *swtele.Aggregate, selected, known bool) {
	a = d.Aggregate(i.Aggregate)
	if a == nil {
		return nil, false, false
	}
	for _, member := range a.Members {
		if swtele.InterfaceKey(member.Port) != i.Key() {
			continue
		}
		if known && selected != member.Selected {
			return nil, false, false
		}
		selected, known = member.Selected, true
	}
	return a, selected, known
}
