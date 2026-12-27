package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/check"
	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
)

// Each count is a number of selected devices. Reasons are aggregated by
// dimension so an operator can distinguish a declined probe from a cold start.
type queryPreparation struct {
	Command       string         `json:"command"`
	Ready         int            `json:"ready"`
	Partial       int            `json:"partial,omitempty"`
	Unavailable   int            `json:"unavailable,omitempty"`
	NotApplicable int            `json:"not_applicable,omitempty"`
	NeedsBaseline int            `json:"needs_previous_sample,omitempty"`
	Gaps          map[string]int `json:"gaps,omitempty"`
}

type requirement struct {
	name     string
	dims     []evidence.Dimension
	sources  []string
	baseline evidence.Dimension
	profile  bool
}

func (a *app) requirements(policy assess.Policy) []requirement {
	rules, err := check.Catalog()
	var risk []evidence.Dimension
	if err == nil {
		for _, m := range rules.Metas() {
			set := policy.Rules[m.ID].Enabled
			if set != nil && !*set || set == nil && policy.OnlyEnabled {
				continue
			}
			risk = append(risk, m.Requires...)
		}
	}
	slices.Sort(risk)
	risk = slices.Compact(risk)
	var groups []requirement
	for cmd, spec := range a.refresh {
		name := strings.TrimPrefix(cmd.CommandPath(), "swtele ")
		g := requirement{name: name, dims: spec.dims}
		switch name {
		case "risk", "report":
			g.dims = risk
		case "devices", "device":
			g.profile = true
		case "path access", "path", "endpoints", "locate":
			g.sources = []string{"fabric", "wireless"}
		}
		groups = append(groups, g)
	}
	groups = append(groups,
		requirement{name: "ledger arp", dims: []evidence.Dimension{swtele.DimARP}},
		requirement{name: "ledger fdb", dims: []evidence.Dimension{swtele.DimMAC}},
		requirement{name: "ledger evpn", sources: []string{"fabric"}},
		requirement{name: "assets history", dims: []evidence.Dimension{swtele.DimSystem, swtele.DimVersion, swtele.DimOpticsInv}},
		requirement{name: "history", dims: []evidence.Dimension{swtele.DimMAC, swtele.DimARP}},
		requirement{name: "trend", dims: []evidence.Dimension{swtele.DimCounters}, baseline: swtele.DimCounters},
		requirement{name: "errors --growing", dims: []evidence.Dimension{swtele.DimInterfaces, swtele.DimCounters}, baseline: swtele.DimCounters},
	)
	slices.SortFunc(groups, func(l, r requirement) int { return strings.Compare(l.name, r.name) })
	return groups
}

// devicePreparation caches dimension and source lookups across all business queries.
type devicePreparation struct {
	current  *swtele.Device
	previous *swtele.Device
	prior    ledger.Round
	profile  []evidence.Dimension
	status   map[evidence.Dimension]evidence.Status
	sources  []ledger.CollectionSource
	hostGap  string
}

func makePreparation(d *swtele.Device, view *workflow.View, current, previous ledger.Round, profile []evidence.Dimension, sources []ledger.CollectionSource) devicePreparation {
	p := devicePreparation{current: d, prior: previous, profile: profile, sources: sources, hostGap: current.HostGap(d.Identity.Mgmt.String()), status: map[evidence.Dimension]evidence.Status{}}
	for _, dim := range profile {
		p.status[dim] = current.Status(d, dim)
	}
	for _, dim := range d.Coverage.Dimensions() {
		p.status[dim] = current.Status(d, dim)
	}
	if _, ok := p.status[swtele.DimConfigBackup]; ok && !slices.Contains(profile, swtele.DimConfigBackup) {
		p.profile = append(slices.Clone(profile), swtele.DimConfigBackup)
	}
	if view.Prev != nil {
		p.previous = view.Prev.ByMgmt(d.Identity.Mgmt)
	}
	return p
}

func (p devicePreparation) comparable(dim evidence.Dimension) bool {
	if p.previous == nil || !p.prior.Status(p.previous, dim).Complete() {
		return false
	}
	a, b := p.current.Identity, p.previous.Identity
	return cache.DeviceKey(a, a.Labels["view"]) == cache.DeviceKey(b, b.Labels["view"]) && p.current.SampleInterval(p.previous, dim) > 0
}

func (p devicePreparation) dimension(dim evidence.Dimension) (evidence.Status, bool) {
	st, exists := p.status[dim]
	if dim == check.DimRoutingPeers {
		ospf, bgp := p.status[swtele.DimOSPF], p.status[swtele.DimBGP]
		switch {
		case ospf.Complete() || bgp.Complete():
			st, exists = evidence.StatusComplete, true
		case ospf.Usable() || bgp.Usable():
			st, exists = evidence.StatusPartial, true
		case ospf != "" && ospf != evidence.StatusUnsupported:
			st, exists = ospf, true
		default:
			st, exists = bgp, bgp != ""
		}
	}
	return st, exists
}

func (q *queryPreparation) count(p devicePreparation, g requirement) {
	if p.hostGap != "" {
		q.Unavailable++
		q.Gaps[p.hostGap]++
		return
	}
	if g.baseline != "" {
		if st, has := p.status[g.baseline]; !has || st == evidence.StatusUnsupported {
			q.NotApplicable++
			return
		}
	}
	dims := g.dims
	if g.profile {
		dims = p.profile
	}
	usable, missing := 0, 0
	for _, dim := range dims {
		st, exists := p.dimension(dim)
		if !exists || st == evidence.StatusUnsupported {
			continue
		}
		if st.Usable() {
			usable++
		}
		if !st.Complete() {
			q.Gaps[string(dim)+"."+st.String()]++
			missing++
		}
	}
	for _, src := range p.sources {
		if !slices.Contains(g.sources, src.Kind) {
			continue
		}
		if src.Status == "complete" {
			usable++
			continue
		}
		q.Gaps[src.Kind+"."+src.Reason]++
		missing++
	}
	switch {
	case missing > 0 && usable > 0:
		q.Partial++
	case missing > 0:
		q.Unavailable++
	case usable == 0:
		q.NotApplicable++
	case g.baseline != "" && !p.comparable(g.baseline):
		q.NeedsBaseline++
		q.Gaps["previous_sample_required"]++
	default:
		q.Ready++
	}
}

func sourceCoverage(sources []ledger.CollectionSource) (map[string][]ledger.CollectionSource, []ledger.CollectionSource) {
	byHost := map[string][]ledger.CollectionSource{}
	var general []ledger.CollectionSource
	for _, src := range sources {
		if src.Kind == "inventory" || src.Status == "not_applicable" {
			continue
		}
		if len(src.Hosts) == 0 {
			general = append(general, src)
			continue
		}
		failed := map[string]bool{}
		for _, h := range src.Failed {
			failed[h] = true
		}
		for _, h := range src.Hosts {
			local := src
			if reason := src.HostFailures[h]; reason != "" {
				local.Reason = reason
			}
			if src.Status == "partial" && len(failed) > 0 && !failed[h] {
				local.Status = "complete"
			}
			byHost[h] = append(byHost[h], local)
		}
	}
	return byHost, general
}

func (a *app) collectionReadiness(v *workflow.View, r *bootstrap.Resources, selection device.Selector) []queryPreparation {
	if v == nil || v.Ledger == nil {
		return nil
	}
	policy := r.Policy
	if len(v.Manifest.AssessPolicy) > 0 {
		var saved assess.Policy
		if json.Unmarshal(v.Manifest.AssessPolicy, &saved) == nil {
			policy = saved
		}
	}
	groups := a.requirements(policy)
	rows := make([]queryPreparation, len(groups))
	for i, g := range groups {
		rows[i] = queryPreparation{Command: g.name, Gaps: map[string]int{}}
	}
	round := v.Manifest.Round()
	var prior ledger.Round
	if prev := v.ComparisonBase(); prev != nil {
		prior = prev.Manifest.Round()
	}
	pop := map[string]*swtele.Device{}
	for _, d := range v.Ledger.Devices() {
		if round.HostGap(d.Identity.Mgmt.String()) != "out_of_scope" {
			pop[d.Identity.Mgmt.String()] = d
		}
	}
	for host, id := range v.Manifest.Unavailable {
		if _, known := pop[host]; !known && selection.Match(id) {
			pop[host] = swtele.New(id, v.Manifest.At)
		}
	}
	local, general := sourceCoverage(v.Manifest.CollectionSources)
	profiles := map[string][]evidence.Dimension{}
	for host, d := range pop {
		platform := d.Identity.Platform
		if _, ok := profiles[platform]; !ok && r.App.Dimensions != nil {
			profiles[platform] = r.App.Dimensions(platform)
		}
		p := makePreparation(d, v, round, prior, profiles[platform], append(local[host], general...))
		for i, g := range groups {
			rows[i].count(p, g)
		}
	}
	return rows
}

func writeReadiness(w io.Writer, summary []queryPreparation) {
	for _, q := range summary {
		if q.Partial+q.Unavailable+q.NeedsBaseline == 0 {
			continue
		}
		fmt.Fprintf(w, "  %s  就绪 %d，部分 %d，缺失 %d，待第二次采样 %d  %s\n", q.Command, q.Ready, q.Partial, q.Unavailable, q.NeedsBaseline, strings.Join(slices.Sorted(maps.Keys(q.Gaps)), ", "))
	}
}
