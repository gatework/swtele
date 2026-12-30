package swtele

import (
	"regexp"
	"strconv"
)

// IRF member numbers are the first coordinate of a physical interface,
// never a slot guessed from a generic two-coordinate Ethernet name.
var irfPhysicalName = regexp.MustCompile(`(?i)^[a-z-]*(?:ethernet|gige|ge)([0-9]+)(?:/[0-9]+){2,3}$`)

// IRFMember identifies a physical interface's unit only within a known IRF.
func (s *Stack) IRFMember(port string) (int, bool) {
	if s == nil || s.Kind != StackIRF || !ValidPortName(port) {
		return 0, false
	}
	m := irfPhysicalName.FindStringSubmatch(InterfaceKey(port))
	if m == nil {
		return 0, false
	}
	id, err := strconv.Atoi(m[1])
	if err != nil || id <= 0 {
		return 0, false
	}
	n := 0
	for _, member := range s.Members {
		if member.ID == id {
			n++
		}
	}
	return id, n == 1
}

type stackEndpoint struct{ member, port int }
type stackEdges map[[2]int]int

// SplitAfter answers whether withdrawing this physical interface would
// disconnect a currently connected IRF. Unknown never proves a safe change.
// The second result identifies a stack interface even without topology.
func (s *Stack) SplitAfter(port string) (Opt[bool], bool) {
	if s == nil || s.Kind != StackIRF || port == "" {
		return Opt[bool]{}, false
	}
	key := InterfaceKey(port)
	var target *StackLink
	for j := range s.Links {
		if InterfaceKey(s.Links[j].Interface) == key {
			if target != nil {
				return Opt[bool]{}, true
			}
			target = &s.Links[j]
		}
	}
	if target == nil {
		return Opt[bool]{}, false
	}
	if target.Port == 0 || len(s.Members) < 2 {
		return Opt[bool]{}, true
	}
	end := stackEndpoint{target.Member, target.Port}
	edges, physical, observations := s.verifiedEdges()
	if edges == nil || !edges.connected(s.Members) {
		return Opt[bool]{}, true
	}
	if target.State == StateUp && physical[end] == 1 {
		peer := observations[end].Neighbor.V
		edges[[2]int{end.member, peer}]--
		edges[[2]int{peer, end.member}]--
	}
	return Some(!edges.connected(s.Members)), true
}

// Every member must report both logical ports. Count reciprocal adjacencies
// with multiplicity so that losing one of two parallel edges is not a split.
func (s *Stack) verifiedEdges() (stackEdges, map[stackEndpoint]int, map[stackEndpoint]StackAdjacency) {
	members := make(map[int]bool, len(s.Members))
	for _, m := range s.Members {
		if m.ID <= 0 || members[m.ID] {
			return nil, nil, nil
		}
		members[m.ID] = true
	}
	if len(s.Topology) != 2*len(members) {
		return nil, nil, nil
	}
	observations := make(map[stackEndpoint]StackAdjacency, len(s.Topology))
	edges := stackEdges{}
	for _, p := range s.Topology {
		k := stackEndpoint{p.Member, p.Port}
		if _, seen := observations[k]; seen || !members[p.Member] || p.Port < 1 || p.Port > 2 {
			return nil, nil, nil
		}
		observations[k] = p
		if p.State == StateDown {
			continue
		}
		peer := p.Neighbor.Or(0)
		if p.State != StateUp || !members[peer] || p.Member == peer {
			return nil, nil, nil
		}
		edges[[2]int{p.Member, peer}]++
	}
	for pair, count := range edges {
		if count != edges[[2]int{pair[1], pair[0]}] {
			return nil, nil, nil
		}
	}
	physical := map[stackEndpoint]int{}
	seen := map[string]bool{}
	for _, l := range s.Links {
		key, k := InterfaceKey(l.Interface), stackEndpoint{l.Member, l.Port}
		if _, exists := observations[k]; !exists || key == "" || seen[key] || l.State != StateUp && l.State != StateDown {
			return nil, nil, nil
		}
		seen[key] = true
		n := physical[k]
		if l.State == StateUp {
			n++
		}
		physical[k] = n
	}
	for k, count := range physical {
		if (count > 0) != (observations[k].State == StateUp) {
			return nil, nil, nil
		}
	}
	return edges, physical, observations
}

func (edges stackEdges) connected(members []Member) bool {
	start := members[0].ID
	seen := map[int]bool{start: true}
	queue := []int{start}
	for len(queue) != 0 {
		from := queue[0]
		queue = queue[1:]
		for pair, n := range edges {
			if pair[0] == from && n > 0 && !seen[pair[1]] {
				seen[pair[1]] = true
				queue = append(queue, pair[1])
			}
		}
	}
	return len(seen) == len(members)
}
