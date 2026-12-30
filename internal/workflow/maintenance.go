package workflow

import (
	"context"
	"slices"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/catalog"
	"github.com/gatework/swtele/topology"
)

// MaintenanceOptions binds the offline model to one published observation.
// A comparison checks independently observed facts, never simulated recovery.
type MaintenanceOptions struct {
	Network         catalog.Snapshot
	VLAN            int
	Now             time.Time
	TTL             time.Duration
	Previous        *View
	PreviousNetwork catalog.Snapshot
}

// MaintenanceReport concerns observed forwarding only. No control-plane
// convergence, traffic rebalancing or application reachability is assumed.
type MaintenanceReport struct {
	Object          string            `json:"object"`
	Verdict         string            `json:"verdict"`
	ObservedAt      time.Time         `json:"observed_at,omitzero"`
	Historical      bool              `json:"historical"`
	ServiceVerified bool              `json:"service_verified"`
	Group           string            `json:"group,omitempty"`
	Bundle          *BundleAssessment `json:"bundle,omitempty"`
	StackSplit      *bool             `json:"stack_split,omitempty"`
	Risks           []string          `json:"risks"`
	Gaps            []string          `json:"gaps"`
	Paths           []MaintenancePath `json:"paths"`
	Lost            int               `json:"lost"`
	Degraded        int               `json:"degraded"`
	Unknown         int               `json:"unknown"`
	Preexisting     int               `json:"preexisting"`
	Compare         string            `json:"compare,omitempty"`
	Comparison      string            `json:"comparison,omitempty"`
}

// MaintenancePath represents one origin, VLAN and destination. Each hop
// must be confirmed in both directions. Count endpoint ports once per origin.
type MaintenancePath struct {
	Origin        string            `json:"origin_key"`
	Destination   string            `json:"destination_key,omitempty"`
	Goal          string            `json:"goal"`
	VLAN          int               `json:"vlan,omitempty"`
	EdgePorts     int               `json:"edge_ports"`
	Before        string            `json:"before"`
	After         string            `json:"after"`
	ExitsBefore   *MaintenanceExits `json:"exits_before,omitempty"`
	ExitsAfter    *MaintenanceExits `json:"exits_after,omitempty"`
	SharedTransit string            `json:"shared_transit_key,omitempty"`
	BeforePath    []MaintenanceHop  `json:"before_path,omitempty"`
	AfterPath     []MaintenanceHop  `json:"after_path,omitempty"`
	State         string            `json:"state"`
	Risks         []string          `json:"risks,omitempty"`
	Gaps          []string          `json:"gaps,omitempty"`
	Previous      string            `json:"previous_observed,omitempty"`
}

// MaintenanceHop contains public identifiers only, including on a key-only read.
type MaintenanceHop struct {
	From     string `json:"from_key"`
	Port     string `json:"port"`
	To       string `json:"to_key"`
	PeerPort string `json:"peer_port"`
}

type withdrawal struct {
	v           *View
	root        *swtele.Device
	port, group string
	opts        MaintenanceOptions
	report      *MaintenanceReport
	obs         networkEvidence
	refs        map[*swtele.Device]map[evidence.Dimension]ObservationRef
	budget      int
}

func addCode(list *[]string, code string) {
	if code != "" && !slices.Contains(*list, code) {
		*list = append(*list, code)
	}
}

func (w *withdrawal) ref(d *swtele.Device, dim evidence.Dimension) ObservationRef {
	if w.refs[d] == nil {
		w.refs[d] = map[evidence.Dimension]ObservationRef{}
	}
	if r, ok := w.refs[d][dim]; ok {
		return r
	}
	r := w.obs.index.Ref(d, "", dim)
	switch {
	case r.Gap != "":
		r.Gap = string(dim) + "_incomplete"
	case !usableForWithdrawal(r):
		r.Gap = "reused_sample"
	case w.opts.Now.IsZero() || r.ObservedAt.After(w.opts.Now):
		r.Gap = "invalid_evidence_time"
	case w.opts.TTL <= 0 || w.opts.Now.Sub(r.ObservedAt) > w.opts.TTL:
		r.Gap = "stale_evidence"
	}
	w.refs[d][dim] = r
	return r
}

func (w *withdrawal) gap(code string)  { addCode(&w.report.Gaps, code) }
func (w *withdrawal) risk(code string) { addCode(&w.report.Risks, code) }

// Maintenance builds a separate removal mask over an immutable ledger. No
// current or historical observation is overwritten by the simulation.
func (v *View) Maintenance(ctx context.Context, d *swtele.Device, port string, o MaintenanceOptions) (ExposureReport, error) {
	r := v.Exposure(d, port, 3)
	m := &MaintenanceReport{Object: "device", Verdict: "unknown", Paths: []MaintenancePath{}, Gaps: []string{}, Risks: []string{}}
	r.Maintenance = m
	if v.latestAtOpen != "" && v.latestAtOpen != v.Ledger.Batch {
		m.Historical = true
		o.Now = v.Ledger.At
	}
	w := &withdrawal{v: v, root: d, port: swtele.InterfaceKey(port), opts: o, report: m, obs: v.networkEvidence(), refs: map[*swtele.Device]map[evidence.Dimension]ObservationRef{}, budget: 1 << 20}
	if w.prepare(port) {
		if err := w.analyze(ctx); err != nil {
			return ExposureReport{}, err
		}
	}
	for _, g := range r.Gaps {
		w.gap(g)
	}
	if o.Previous != nil {
		if err := w.compare(ctx, port); err != nil {
			return ExposureReport{}, err
		}
	}
	m.finish()
	for _, g := range m.Gaps {
		networkGap(&r.NetworkScope, g)
	}
	return r, ctx.Err()
}

func (w *withdrawal) prepare(port string) bool {
	d, m := w.root, w.report
	ref := w.ref(d, swtele.DimInterfaces)
	m.ObservedAt = ref.ObservedAt
	w.gap(ref.Gap)
	if w.v.Graph == nil || w.v.restrictedTopology {
		w.gap("restricted_topology")
		return false
	}
	if port == "" {
		return true
	}
	m.Object = "port"
	i := d.Interfaces.Get(port)
	if a := d.Aggregate(port); a != nil {
		m.Object, m.Group = "aggregate", PublicPort(a.Name)
		w.group = swtele.InterfaceKey(a.Name)
	} else if split, ok := w.v.StackWithdrawal(d, port); ok {
		if gap := w.ref(d, swtele.DimStack).Gap; gap != "" {
			w.gap(gap)
			split = nil
		}
		m.StackSplit = split
		switch {
		case split == nil:
			w.gap("stack_links_incomplete")
		case *split:
			w.risk("stack_split")
		default:
			w.risk("stack_link_removed")
		}
		// An IRF adjacency is not an Ethernet edge in the LLDP graph.
		return false
	} else if i == nil || i.Kind != swtele.KindPhysical {
		w.gap("port_unavailable")
		return false
	} else {
		if !w.member(i) {
			return false
		}
	}
	if w.group != "" {
		if a := d.Aggregate(w.group); a != nil {
			m.Group = PublicPort(a.Name)
			w.bundle(a.Name, port)
		} else {
			w.gap("aggregates_incomplete")
		}
	}
	return true
}

func (w *withdrawal) member(i *swtele.Interface) bool {
	w.group = swtele.InterfaceKey(i.Aggregate)
	for _, a := range w.root.Aggregates {
		for _, member := range a.Members {
			if swtele.InterfaceKey(member.Port) != w.port {
				continue
			}
			if w.group != "" && w.group != swtele.InterfaceKey(a.Name) {
				w.gap("aggregate_conflict")
				return false
			}
			w.group = swtele.InterfaceKey(a.Name)
		}
	}
	if w.group == "" && w.v.Graph.Role(w.root, i.Name) == topology.RoleEdge {
		if i.Switching == nil || i.Switching.Mode != swtele.ModeAccess {
			w.gap("attachment_unverified")
			return true
		}
		if w.opts.VLAN != 0 && i.Switching.PVID.OK && w.opts.VLAN != i.Switching.PVID.V {
			w.gap("vlan_mismatch")
			return true
		}
		if i.Up() && i.Admin != swtele.StateDown && w.ref(w.root, swtele.DimInterfaces).Gap == "" {
			w.risk("local_attachment_removed")
		} else if i.Oper == swtele.StateDown || i.Admin == swtele.StateDown {
			w.risk("already_down")
		} else {
			w.gap("port_incomplete")
		}
	}
	return true
}

func (w *withdrawal) bundle(group, port string) {
	v := w.v
	if prev := w.opts.Previous; prev != nil {
		d := prev.Ledger.ByMgmt(w.root.Identity.Mgmt)
		if d != nil && d.SameObservation(w.root.Identity) && !w.obs.index.hardwareChanged(w.root, prev.Measurements(), d) {
			v = v.WithPrevious(prev)
		}
	}
	b := v.MaintenanceBundle(w.root, group, port)
	if b.InBPS != nil || b.OutBPS != nil {
		if gap := w.ref(w.root, swtele.DimRates).Gap; gap != "" {
			addCode(&b.Gaps, gap)
			b.InBPS, b.OutBPS = nil, nil
		}
	}
	w.report.Bundle = &b
	w.gap(w.ref(w.root, swtele.DimAggregates).Gap)
	for _, g := range b.Gaps {
		w.gap(g)
	}
	for _, r := range b.Risks {
		w.risk(r)
	}
	if b.ActiveAfter == nil || b.ActiveBefore == nil {
		return
	}
	switch {
	case *b.ActiveBefore == 0:
		w.risk("already_down")
	case *b.ActiveAfter == 0:
		w.risk("bundle_lost")
	case *b.ActiveAfter == 1 && *b.ActiveBefore > 1:
		w.risk("last_member")
	case *b.ActiveAfter < *b.ActiveBefore:
		w.risk("capacity_reduced")
	}
	if b.CapacityAfter != nil && *b.ActiveAfter > 0 {
		if b.InBPS != nil && *b.InBPS > float64(*b.CapacityAfter) {
			w.risk("in_overload")
		}
		if b.OutBPS != nil && *b.OutBPS > float64(*b.CapacityAfter) {
			w.risk("out_overload")
		}
	}
}

func (m *MaintenanceReport) finish() {
	for _, p := range m.Paths {
		switch p.State {
		case "lost":
			m.Lost++
		case "degraded":
			m.Degraded++
		case "unknown":
			m.Unknown++
		case "preexisting":
			m.Preexisting++
		}
		for _, g := range p.Gaps {
			addCode(&m.Gaps, g)
		}
		for _, r := range p.Risks {
			addCode(&m.Risks, r)
		}
	}
	if len(m.Paths) == 0 && m.StackSplit == nil {
		addCode(&m.Gaps, "paths_unverified")
	}
	switch {
	case slices.Contains(m.Gaps, "stale_evidence") || slices.Contains(m.Gaps, "invalid_evidence_time") || slices.Contains(m.Gaps, "reused_sample"):
		m.Verdict = "unknown"
	case m.Lost > 0 || slices.Contains(m.Risks, "local_attachment_removed") || slices.Contains(m.Risks, "stack_split"):
		m.Verdict = "loss"
	case slices.Contains(m.Risks, "in_overload") || slices.Contains(m.Risks, "out_overload"):
		m.Verdict = "overload"
	case m.Degraded > 0 || len(m.Risks) > 0:
		m.Verdict = "risk"
	case m.Unknown > 0 || len(m.Gaps) > 0:
		m.Verdict = "unknown"
	case m.Preexisting > 0:
		m.Verdict = "preexisting"
	default:
		m.Verdict = "no_new_blockage"
	}
	slices.Sort(m.Gaps)
	slices.Sort(m.Risks)
}
