package path

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/catalog"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/topology"
)

// Terminal identifies one end of a relation.
type Terminal struct {
	Node string `json:"node"`
	Port string `json:"port,omitempty"`
}

// Segment describes the evidence for one hop. Carriage is separate from wiring.
type Segment struct {
	window          sampleWindow
	From            Terminal `json:"from"`
	To              Terminal `json:"to"`
	Kind            string   `json:"kind"`
	Evidence        string   `json:"evidence"`
	Carriage        string   `json:"vlan_carriage,omitempty"`
	ReverseCarriage string   `json:"reverse_vlan_carriage,omitempty"`
	// Confirmed distinguishes bilateral observation from manual corroboration.
	Confirmed bool     `json:"confirmed,omitempty"`
	Members   []string `json:"members,omitempty"`
}

// TargetOutcome summarizes only the shortest physical branches shown for
// one target. A permitted branch says nothing about failure independence.
type TargetOutcome struct {
	Target   string `json:"target"`
	Physical bool   `json:"physical"`
	Carriage string `json:"vlan_carriage,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

// AccessTree contains paths to targets and links which could not be followed.
type AccessTree struct {
	// StartEvidence identifies the declaration behind a manual starting point.
	Reason        string          `json:"reason,omitempty"`
	Targets       []string        `json:"suggested_targets,omitempty"`
	StartEvidence string          `json:"start_evidence,omitempty"`
	Scope         string          `json:"scope,omitempty"`
	Start         string          `json:"start"`
	Outcomes      []TargetOutcome `json:"outcomes,omitempty"`
	Branches      [][]Segment     `json:"branches,omitempty"`
	// Partial contains observed or declared physical branches when the target is unreachable.
	Partial   [][]Segment `json:"partial_branches,omitempty"`
	Gaps      []Segment   `json:"gaps,omitempty"`
	Truncated bool        `json:"truncated,omitempty"`
}

// AccessMap indexes observed and declared cabling. Keys use management addresses for ledger nodes.
type AccessMap struct {
	skew      time.Duration
	edges     map[string][]Segment
	aliases   map[string]string
	ambiguous map[string][]string
	cores     []string
	links     []Segment
}

func endKey(t Terminal) Terminal {
	t.Port = swtele.InterfaceKey(t.Port)
	return t
}

func nodeEnd(e topology.End) Terminal {
	if e.Device != nil {
		return Terminal{Node: e.Device.Identity.Mgmt.String(), Port: e.Port}
	}
	return Terminal{Node: e.Name, Port: e.Port}
}

// BuildAccessMap indexes a single time-consistent view for tracing access paths.
func BuildAccessMap(l *ledger.Ledger, g *topology.Graph, c catalog.Snapshot, site, scope string, vlan int) *AccessMap {
	return BuildAccessMapWithin(l, g, c, site, scope, vlan, 0)
}

// BuildAccessMapWithin keeps physical links when samples cannot establish a
// forwarding path. A positive skew additionally bounds the whole branch.
func BuildAccessMapWithin(l *ledger.Ledger, g *topology.Graph, c catalog.Snapshot, site, scope string, vlan int, skew time.Duration) *AccessMap {
	m := &AccessMap{skew: skew, edges: map[string][]Segment{}, aliases: map[string]string{}, ambiguous: map[string][]string{}}
	b := selectScope(c, site, scope)
	if !b.valid {
		return m
	}
	manualNodes := m.indexNodes(l, c, b)
	var list []Segment
	for _, link := range g.Links {
		if !b.link(link) {
			continue
		}
		s := Segment{
			From: nodeEnd(link.A), To: nodeEnd(link.B), Kind: "physical", Evidence: string(link.State),
			Confirmed: link.State == topology.Confirmed,
			Carriage:  LinkCarriage(link.A, link.B, vlan), ReverseCarriage: LinkCarriage(link.B, link.A, vlan),
		}
		if !s.Confirmed || !segmentEvidence(&s.window, link, skew) {
			s.Carriage, s.ReverseCarriage = "unknown", "unknown"
		}
		if link.A.Device == nil {
			link = link.Reversed()
		}
		if a := link.A.Device.Aggregate(link.A.Port); a != nil {
			for _, member := range a.Selected() {
				s.Members = append(s.Members, member.Port)
			}
		}
		list = append(list, s)
	}
	for _, r := range c.Links {
		if !b.declaredLink(r, manualNodes) || r.ScopeConflict && (b.id != "" || b.site != "") {
			continue
		}
		s := Segment{From: Terminal{m.node(r.From), r.FromPort}, To: Terminal{m.node(r.To), r.ToPort}, Kind: r.Kind, Evidence: "manual"}
		if s.Kind == "cable" {
			s.Kind = "physical"
		}
		if r.ScopeConflict || len(m.ambiguous[r.From]) > 0 || len(m.ambiguous[r.To]) > 0 {
			s.Evidence = "conflict"
			list = append(list, s)
			continue
		}
		list = mergeLink(list, s)
	}
	m.links = list
	m.indexEdges(l, list)
	return m
}

func segmentEvidence(win *sampleWindow, link topology.Link, skew time.Duration) bool {
	if link.A.Device == nil || link.B.Device == nil {
		return false
	}
	hops := []Hop{{Device: link.A.Device, Out: link.A.Port}, {Device: link.B.Device, In: link.B.Port}}
	return includeLinks(win, hops) && win.Within(skew)
}

// accessScope binds a catalog scope to observed switches through its declared
// site or explicit management addresses. An unbound VPC has only manual links.
type accessScope struct {
	id, site, boundSite string
	valid               bool
	nodes               map[string]bool
	siteScopes          map[string]bool
}

func selectScope(c catalog.Snapshot, site, id string) accessScope {
	b := accessScope{id: id, site: site, valid: id == "", nodes: map[string]bool{}, siteScopes: map[string]bool{}}
	for _, s := range c.Scopes {
		if s.Site != "" && s.Site == site {
			b.siteScopes[s.ID] = true
		}
		if id != "" && s.ID == id {
			b.boundSite = s.Site
			b.valid = site == "" || s.Site == "" || s.Site == site
		}
	}
	for _, n := range c.Nodes {
		if id != "" && n.Scope == id && n.Mgmt != "" {
			b.nodes[n.Mgmt] = true
		}
	}
	return b
}

func (b accessScope) observed(d *swtele.Device) bool {
	if d == nil {
		return false
	}
	site := d.Identity.Site
	if required := cmp.Or(b.site, b.boundSite); required != "" && site != "" && site != required {
		return false
	}
	if b.id == "" {
		return b.site == "" || b.site == site
	}
	return b.nodes[d.Identity.Mgmt.String()] || b.boundSite != "" && site == b.boundSite
}

func (b accessScope) manual(n catalog.Node, aliases map[string]string) bool {
	if b.id != "" {
		return n.Scope == b.id
	}
	return b.site == "" || b.siteScopes[n.Scope] || n.Mgmt != "" && aliases[n.Mgmt] != ""
}

func (b accessScope) link(l topology.Link) bool {
	if l.A.Device != nil && !b.observed(l.A.Device) {
		return false
	}
	if l.B.Device != nil && !b.observed(l.B.Device) {
		return false
	}
	return l.A.Device != nil || l.B.Device != nil
}

func (b accessScope) declaredLink(r catalog.Link, nodes map[string]bool) bool {
	if r.CrossScope() && (nodes[r.From] || nodes[r.To]) {
		return true
	}
	if b.id != "" && r.Scope != "" {
		return b.id == r.Scope
	}
	if b.id == "" && (b.site == "" || r.Scope != "" && b.siteScopes[r.Scope]) {
		return true
	}
	return nodes[r.From] && nodes[r.To]
}

func compatibleEnd(a, b Terminal) bool {
	return a.Node == b.Node && (a.Port == "" || b.Port == "" || a.Port == b.Port)
}

func mergeLink(list []Segment, s Segment) []Segment {
	if s.Kind != "physical" {
		return append(list, s)
	}
	a, b := endKey(s.From), endKey(s.To)
	var match, count int
	var from, to Terminal
	for j, e := range list {
		if e.Kind != s.Kind || e.Evidence == "manual_candidate" {
			continue
		}
		x, y := endKey(e.From), endKey(e.To)
		switch {
		case compatibleEnd(a, x) && compatibleEnd(b, y):
			from, to = s.From, s.To
		case compatibleEnd(a, y) && compatibleEnd(b, x):
			from, to = s.To, s.From
		default:
			if a.Port != "" && (a == x || a == y) || b.Port != "" && (b == x || b == y) {
				list[j].Evidence, s.Evidence = "conflict", "conflict"
			}
			continue
		}
		match, count = j, count+1
	}
	if count == 0 {
		return append(list, s)
	}
	e := &list[match]
	// Parallel cables and shared media cannot identify a single direct adjacency.
	if count > 1 || e.Evidence == string(topology.Shared) {
		if s.Evidence != "conflict" {
			s.Evidence = "manual_candidate"
		}
		return append(list, s)
	}
	e.From.Port, e.To.Port = cmp.Or(e.From.Port, from.Port), cmp.Or(e.To.Port, to.Port)
	switch {
	case s.Evidence == "conflict" || e.Evidence == "conflict":
		e.Evidence = "conflict"
	case e.Evidence != "manual":
		e.Evidence = "verified"
	}
	return list
}

// Relations returns reconciled manual and discovered relations, including conflicts.
func (m *AccessMap) Relations() []Segment { return slices.Clone(m.links) }

// HasCore reports whether the selected scope has at least one declared core.
func (m *AccessMap) HasCore() bool { return len(m.cores) > 0 }

// Trace returns bounded physical paths. Conflicts and unconfirmed adjacencies stop a branch.
func (m *AccessMap) Trace(start, to string) AccessTree {
	for _, name := range []string{start, to} {
		if candidates := m.ambiguous[name]; len(candidates) > 0 {
			return AccessTree{Start: start, Reason: "节点 " + name + " 对应多个对象，请用管理地址或节点 ID 指定", Targets: slices.Clone(candidates)}
		}
	}
	start = m.node(start)
	t := AccessTree{Start: start}
	targets := slices.Clone(m.cores)
	slices.Sort(targets)
	targets = slices.Compact(targets)
	if to != "" {
		target := m.node(to)
		if m.aliases[to] == "" && len(m.edges[target]) == 0 {
			t.Reason = "当前范围找不到目标节点 " + to
			t.Targets = targets
			if len(t.Targets) == 0 {
				t.Targets = m.neighborTargets(start)
			}
			return t
		}
		targets = []string{target}
	}
	if len(targets) == 0 {
		t.Reason = "当前范围未登记核心节点，可用 --to 指定目标"
		t.Targets = m.neighborTargets(start)
		return t
	}
	// Walk shortest paths independently to each core. Equal-cost uplinks survive.
	missing := false
	for _, target := range targets {
		startIndex := len(t.Branches)
		m.traceTarget(&t, target)
		outcome := targetOutcome(target, t.Branches[startIndex:], t.Truncated, m.skew)
		t.Outcomes = append(t.Outcomes, outcome)
		missing = missing || !outcome.Physical
	}
	if missing {
		m.tracePartial(&t)
	}
	return t
}

func targetOutcome(target string, branches [][]Segment, truncated bool, skew time.Duration) TargetOutcome {
	r := TargetOutcome{Target: target, Physical: len(branches) > 0}
	switch {
	case truncated:
		r.Reason = "达到路径展开上限，未完成核对"
	case !r.Physical:
		r.Reason = "未找到连续物理路径，请核对邻居和接线"
	case len(branches[0]) == 0:
		r.Reason = "起点即目标，无需跨设备"
	default:
		r.Carriage = "blocked"
		for _, branch := range branches {
			switch branchCarriage(branch, skew) {
			case "allowed":
				r.Carriage = "allowed"
				return r
			case "unknown":
				r.Carriage = "unknown"
			}
		}
		if r.Carriage == "blocked" {
			r.Reason = "所列物理路径均有阻断，请核对端口、VLAN 和生成树"
		} else {
			r.Reason = "已找到物理路径，VLAN 转发证据不足"
		}
	}
	return r
}

func branchCarriage(branch []Segment, skew time.Duration) string {
	status := "allowed"
	var win sampleWindow
	for _, s := range branch {
		win = win.With(s.window.First).With(s.window.Last)
		switch {
		case !s.Confirmed:
			status = "unknown"
		case s.Carriage == "blocked":
			return "blocked"
		case s.Carriage != "allowed":
			status = "unknown"
		}
	}
	if !win.Within(skew) {
		return "unknown"
	}
	return status
}

// ResultStatus reports whether each requested target has at least one
// evidenced forward path. Local targets need no inter-switch links.
func (t AccessTree) ResultStatus() string {
	if t.Truncated || len(t.Outcomes) == 0 || t.StartEvidence != "" || t.Reason != "" {
		return "partial"
	}
	for _, target := range t.Outcomes {
		if !target.Physical || target.Target != t.Start && target.Carriage != "allowed" {
			return "partial"
		}
	}
	return "ok"
}

func (m *AccessMap) neighborTargets(node string) []string {
	var names []string
	for _, edge := range m.edges[node] {
		if traversable(edge) {
			names = append(names, edge.To.Node)
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

func traversable(s Segment) bool {
	return (s.Kind == "physical" || s.Kind == "cable") && slices.Contains([]string{"manual", "verified", "confirmed"}, s.Evidence)
}

func (m *AccessMap) traceTarget(t *AccessTree, target string) {
	dist := map[string]int{target: 0}
	q := []string{target}
	for i := 0; i < len(q); i++ {
		for _, s := range m.edges[q[i]] {
			if _, seen := dist[s.To.Node]; seen || !traversable(s) {
				continue
			}
			dist[s.To.Node] = dist[q[i]] + 1
			q = append(q, s.To.Node)
		}
	}
	var visit func(string, []Segment)
	visit = func(n string, path []Segment) {
		if len(t.Branches) >= 64 || len(path) > 32 {
			t.Truncated = true
			return
		}
		if n == target {
			t.Branches = append(t.Branches, slices.Clone(path))
			return
		}
		for _, s := range m.edges[n] {
			if !traversable(s) {
				continue
			}
			if d, ok := dist[s.To.Node]; ok && d < dist[n] {
				visit(s.To.Node, append(path, s))
			}
		}
	}
	visit(t.Start, nil)
}

// tracePartial walks away from the attachment through evidenced physical
// neighbors. The distance gradient excludes cycles without inventing an uplink.
func (m *AccessMap) tracePartial(t *AccessTree) {
	dist := map[string]int{t.Start: 0}
	queue := []string{t.Start}
	for i := 0; i < len(queue); i++ {
		n := queue[i]
		if dist[n] >= 32 {
			continue
		}
		for _, e := range m.edges[n] {
			if _, seen := dist[e.To.Node]; !seen && traversable(e) {
				dist[e.To.Node] = dist[n] + 1
				queue = append(queue, e.To.Node)
			}
		}
	}
	leaves := 0
	var walk func(string, []Segment)
	walk = func(n string, branch []Segment) {
		if leaves >= 64 {
			t.Truncated = true
			return
		}
		hasNext := false
		for _, e := range m.edges[n] {
			if !traversable(e) {
				t.Gaps = append(t.Gaps, e)
				continue
			}
			d, ok := dist[e.To.Node]
			if !ok {
				t.Truncated = true
				continue
			}
			if d != dist[n]+1 {
				continue
			}
			hasNext = true
			walk(e.To.Node, append(branch, e))
		}
		if !hasNext {
			leaves++
		}
		if !hasNext && len(branch) > 0 && !slices.ContainsFunc(t.Outcomes, func(o TargetOutcome) bool {
			return o.Physical && o.Target == n
		}) {
			t.Partial = append(t.Partial, slices.Clone(branch))
		}
	}
	walk(t.Start, nil)
}

func (m *AccessMap) node(s string) string { return cmp.Or(m.aliases[s], s) }

// A management address is authoritative. Stable IDs outrank display names,
// but neither may select an arbitrary claimant when several nodes share it.
func (m *AccessMap) indexNodes(l *ledger.Ledger, c catalog.Snapshot, b accessScope) map[string]bool {
	type claim struct{ key, id string }
	var ids, names []claim
	for _, d := range l.Devices() {
		if !b.observed(d) {
			continue
		}
		id := d.Identity.Mgmt.String()
		m.aliases[id] = id
		ids = append(ids, claim{d.Identity.ID, id})
		names = append(names, claim{d.Name(), id})
		if strings.EqualFold(d.Identity.Role, "core") {
			m.cores = append(m.cores, id)
		}
	}
	manualNodes := map[string]bool{}
	for _, n := range c.Nodes {
		if !b.manual(n, m.aliases) {
			continue
		}
		manualNodes[n.ID] = true
		id := cmp.Or(m.aliases[n.Mgmt], n.ID)
		ids = append(ids, claim{n.ID, id})
		names = append(names, claim{n.Name, id})
		if strings.EqualFold(n.Kind, "core") {
			m.cores = append(m.cores, id)
		}
	}
	for _, claims := range [][]claim{ids, names} {
		byKey := map[string][]string{}
		for _, c := range claims {
			if c.key != "" && m.aliases[c.key] == "" && len(m.ambiguous[c.key]) == 0 {
				byKey[c.key] = append(byKey[c.key], c.id)
			}
		}
		for key, candidates := range byKey {
			slices.Sort(candidates)
			candidates = slices.Compact(candidates)
			if len(candidates) == 1 {
				m.aliases[key] = candidates[0]
			} else {
				m.ambiguous[key] = candidates
			}
		}
	}
	return manualNodes
}
