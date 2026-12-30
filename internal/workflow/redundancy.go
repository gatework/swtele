package workflow

import (
	"cmp"
	"math"
	"slices"
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/priority"
	"github.com/gatework/swtele/topology"
)

// Redundancy counts operational members of one aggregate or physical links
// of one stack port. Capacity is the sum of selected member line speeds;
// it does not measure actual headroom or establish a backup path.
type Redundancy struct {
	Kind         string           `json:"kind"`
	Port         string           `json:"port,omitempty"`
	State        string           `json:"state"`
	Members      int              `json:"members"`
	Active       *int             `json:"active,omitempty"`
	MinLinks     *int             `json:"min_links,omitempty"`
	CapacityBPS  *uint64          `json:"capacity_bps,omitempty"`
	ObservedAt   time.Time        `json:"observed_at"`
	InterfaceAt  time.Time        `json:"interface_at,omitzero"`
	Technology   swtele.StackKind `json:"technology,omitempty"`
	StackMembers int              `json:"stack_members,omitempty"`
	Member       int              `json:"member,omitempty"`
	StackPort    int              `json:"stack_port,omitempty"`
}

// RedundancyReport keeps distinct upstream neighbors separate from verified
// redundant components. Multiple LLDP peers cannot prove a failover path.
type RedundancyReport struct {
	NetworkScope

	UpstreamPeers *int         `json:"upstream_peers,omitempty"`
	Items         []Redundancy `json:"items"`
}

// Redundancy accepts the name of a logical group or one of its members.
// Incomplete observations cannot establish a zero or a surviving capacity.
func (v *View) Redundancy(d *swtele.Device, port string) RedundancyReport {
	r := RedundancyReport{NetworkScope: v.networkScope(d, port), Items: []Redundancy{}}
	obs := v.networkEvidence()
	if obs.index.Ref(d, port, swtele.DimAggregates).Gap == "" {
		var active map[string]int
		if obs.index.Ref(d, port, swtele.DimInterfaces).Gap == "" {
			active = priority.ActiveMembers(d, obs.index.observed.round, v.Manifest.ObservationSkew)
		}
		r.aggregates(d, active)
	} else if port == "" || d.Aggregate(port) != nil {
		networkGap(&r.NetworkScope, "aggregates_incomplete")
	}
	if obs.index.Ref(d, port, swtele.DimStack).Gap == "" {
		if d.Stack != nil {
			r.stack(d.Stack, d.CollectedAt(swtele.DimStack))
		}
	} else if port == "" {
		networkGap(&r.NetworkScope, "stack_incomplete")
	}
	if port == "" || len(r.Items) == 0 {
		r.upstream(v, obs, d)
	}
	if port != "" && len(r.Items) == 0 {
		networkGap(&r.NetworkScope, "redundancy_unverified")
	}
	slices.SortFunc(r.Items, func(a, b Redundancy) int {
		return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Port, b.Port),
			cmp.Compare(a.Member, b.Member), cmp.Compare(a.StackPort, b.StackPort))
	})
	if len(r.Items) > maxNetworkItems {
		r.Items = r.Items[:maxNetworkItems]
		networkGap(&r.NetworkScope, "traversal_limit")
	}
	return r
}

func (r *RedundancyReport) upstream(v *View, obs networkEvidence, d *swtele.Device) {
	links := v.dependencies(obs, d, r.Port, 1, "upstream")
	for _, gap := range links.Gaps {
		networkGap(&r.NetworkScope, gap)
	}
	if len(links.Gaps) != 0 {
		return
	}
	peers := map[string]bool{}
	var window topology.Window
	for _, l := range links.Items {
		window = window.With(l.From.ObservedAt).With(l.To.ObservedAt)
		peers[l.To.DeviceKey] = true
	}
	if !window.Within(v.Manifest.ObservationSkew) {
		networkGap(&r.NetworkScope, "neighbor_time_incompatible")
		return
	}
	n := len(peers)
	r.UpstreamPeers = &n
}

func (r *RedundancyReport) aggregates(d *swtele.Device, active map[string]int) {
	for _, a := range d.Aggregates {
		key := swtele.InterfaceKey(a.Name)
		if r.Port != "" && swtele.InterfaceKey(r.Port) != key && !slices.ContainsFunc(a.Members, func(m swtele.AggMember) bool {
			return swtele.InterfaceKey(m.Port) == swtele.InterfaceKey(r.Port)
		}) {
			continue
		}
		item := Redundancy{Kind: "aggregate", Port: a.Name, State: "unknown", Members: len(a.Members),
			ObservedAt: d.CollectedAt(swtele.DimAggregates), InterfaceAt: d.CollectedAt(swtele.DimInterfaces)}
		n, known := active[key]
		if known {
			item.State, item.Active = memberState(n, item.Members), &n
			item.CapacityBPS = memberCapacity(d, a)
			if a.MinLinks.OK {
				item.MinLinks = &a.MinLinks.V
			}
			if a.Mode == swtele.AggLACP && slices.ContainsFunc(a.Members, func(m swtele.AggMember) bool {
				return m.Selected && (m.Flags == "" || m.PartnerFlags == "")
			}) {
				networkGap(&r.NetworkScope, "lacp_unverified")
			}
			if item.CapacityBPS == nil {
				networkGap(&r.NetworkScope, "capacity_unknown")
			}
		} else {
			networkGap(&r.NetworkScope, "member_state_unknown")
		}
		r.Items = append(r.Items, item)
	}
}

func memberState(active, members int) string {
	switch {
	case active == 0:
		return "lost"
	case active < members:
		return "degraded"
	case active == 1:
		return "single"
	default:
		return "multiple"
	}
}

func memberCapacity(d *swtele.Device, a swtele.Aggregate) *uint64 {
	var sum uint64
	for _, m := range a.Members {
		if !m.Selected {
			continue
		}
		if m.LACPAbnormal() {
			return nil
		}
		i := d.Interfaces.Get(m.Port)
		if i == nil || i.Protocol == swtele.StateDown || i.Speed.Or(0) == 0 || i.Speed.V > math.MaxUint64-sum {
			return nil
		}
		sum += i.Speed.V
	}
	return &sum
}

func (r *RedundancyReport) stack(stack *swtele.Stack, at time.Time) {
	base := Redundancy{Kind: "stack", Technology: stack.Kind, StackMembers: len(stack.Members), State: "unknown", ObservedAt: at}
	if len(stack.Links) == 0 {
		if r.Port == "" {
			r.Items = append(r.Items, base)
			networkGap(&r.NetworkScope, "stack_links_unavailable")
		}
		return
	}
	members := map[int]bool{}
	for _, m := range stack.Members {
		members[m.ID] = true
	}
	groups := map[[2]int][]swtele.StackLink{}
	claims := map[string]int{}
	for _, link := range stack.Links {
		claims[swtele.InterfaceKey(link.Interface)]++
		if link.Port <= 0 || link.Member <= 0 {
			// The member-table variant has no logical port number.
			// Two unrelated cables must not form a fabricated port zero.
			if r.Port == "" || swtele.InterfaceKey(link.Interface) == swtele.InterfaceKey(r.Port) {
				x := base
				x.Member, x.Port, x.Members = link.Member, link.Interface, 1
				r.Items = append(r.Items, x)
				networkGap(&r.NetworkScope, "stack_links_incomplete")
			}
			continue
		}
		k := [2]int{link.Member, link.Port}
		groups[k] = append(groups[k], link)
	}
	for k, group := range groups {
		if r.Port != "" && !slices.ContainsFunc(group, func(l swtele.StackLink) bool {
			return swtele.InterfaceKey(r.Port) == swtele.InterfaceKey(l.Interface)
		}) {
			continue
		}
		x := base
		x.Member, x.StackPort, x.Members = k[0], k[1], len(group)
		n, known := stackActive(group, claims)
		if known && members[x.Member] && len(members) == len(stack.Members) {
			x.State, x.Active = memberState(n, len(group)), &n
		} else {
			networkGap(&r.NetworkScope, "stack_links_incomplete")
		}
		r.Items = append(r.Items, x)
	}
}

func stackActive(group []swtele.StackLink, claims map[string]int) (int, bool) {
	up := 0
	for _, l := range group {
		key := swtele.InterfaceKey(l.Interface)
		if key == "" || claims[key] != 1 {
			return 0, false
		}
		if l.State == swtele.StateUp {
			up++
		} else if l.State != swtele.StateDown {
			return 0, false
		}
	}
	return up, true
}
