package workflow

import (
	"cmp"
	"context"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/alert"
	"github.com/gatework/swtele/diagnosis"
	"github.com/gatework/swtele/priority"
)

// SituationInput separates frozen patrol changes from a read-only preview
// of current priority and maintenance. History is continuous, newest first.
type SituationInput struct {
	Before                            *View
	Window                            EvidenceWindow
	Source, Compare, Section, SiteKey string
	Comparable                        bool
	Current, Past                     *Review
	Decisions                         []alert.Record
	Changes                           map[string]string
	History, Recent                   []*View
	Gaps                              []string
	TrendGaps                         []string
}

// SituationReport exposes only safe, structured projections of known fields.
type SituationReport struct {
	Batch        string           `json:"batch,omitempty"`
	Compare      string           `json:"compare,omitempty"`
	PublishedAt  time.Time        `json:"published_at,omitzero"`
	Source       string           `json:"source"`
	Comparable   bool             `json:"comparable"`
	TrendStatus  string           `json:"trend_status"`
	TrendGaps    []string         `json:"trend_gaps,omitempty"`
	TrendBatches []string         `json:"trend_batches,omitempty"`
	SiteKey      string           `json:"site_key,omitempty"`
	Section      string           `json:"section"`
	Summary      SituationCounts  `json:"summary"`
	SiteCount    int              `json:"site_count"`
	Sites        []SituationSite  `json:"sites"`
	Recent       []RecentEvidence `json:"recent"`
	Gaps         []string         `json:"gaps,omitempty"`
	Cursor       string           `json:"cursor"`
	Total        int              `json:"total"`
	Items        []SituationItem  `json:"items"`
	NextActions  []Action         `json:"next_actions,omitempty"`
}

// SituationCounts counts distinct devices separately from findings.
type SituationCounts struct {
	Targets    int `json:"targets"`
	Blind      int `json:"blind_devices"`
	Affected   int `json:"devices_with_findings"`
	Urgent     int `json:"urgent"`
	New        int `json:"new"`
	Worse      int `json:"worse"`
	Persistent int `json:"persistent"`
	Improved   int `json:"improved"`
	Resolved   int `json:"resolved"`
	Unverified int `json:"unverified"`
	Silenced   int `json:"silenced"`
	Folded     int `json:"folded"`
	Watching   int `json:"observations"`
}

// SituationSite shows the population even for sites with no usable observations.
type SituationSite struct {
	SituationCounts
	SiteKey    string         `json:"site_key"`
	BlindSpots map[string]int `json:"blind_spots,omitempty"`
}

// RecentEvidence is a later publication, not a replacement baseline.
type RecentEvidence struct {
	Batch        string         `json:"batch"`
	PublishedAt  time.Time      `json:"published_at"`
	Kind         string         `json:"kind"`
	Targets      int            `json:"targets"`
	FreshDevices int            `json:"fresh_devices"`
	Dimensions   map[string]int `json:"fresh_by_dimension,omitempty"`
	Gaps         map[string]int `json:"gaps,omitempty"`
}

// SituationItem is either a finding or a non-notifying observation.
type SituationItem struct {
	Importance   string                 `json:"importance,omitempty"`
	SiteKey      string                 `json:"site_key"`
	Role         string                 `json:"role"`
	DeviceKey    string                 `json:"device_key"`
	Port         string                 `json:"port,omitempty"`
	Rule         string                 `json:"rule,omitempty"`
	Priority     priority.Level         `json:"priority,omitempty"`
	Critical     bool                   `json:"critical,omitempty"`
	Change       string                 `json:"change"`
	ObservedAt   time.Time              `json:"observed_at,omitzero"`
	Metric       string                 `json:"metric,omitempty"`
	Direction    string                 `json:"direction,omitempty"`
	Rounds       int                    `json:"rounds,omitempty"`
	Verification *SituationVerification `json:"verification,omitempty"`
	Impact       *SituationImpact       `json:"impact,omitempty"`
	NextActions  []Action               `json:"next_actions,omitempty"`
}

// SituationVerification gives the basis of a recovery without exposing
// device text or implying application recovery. ObservedAt on the item
// is the oldest required current sample, PreviousAt the prior observation.
type SituationVerification struct {
	PreviousAt time.Time            `json:"previous_at"`
	Dimensions []evidence.Dimension `json:"dimensions"`
	Basis      string               `json:"basis"`
}

// SituationImpact describes potential downstream exposure, never user counts.
type SituationImpact struct {
	Devices int      `json:"downstream_devices"`
	Ports   int      `json:"downstream_ports"`
	MACs    *int     `json:"potential_macs,omitempty"`
	Gaps    []string `json:"gaps,omitempty"`
}

// ResultStatus never converts an unverified baseline into an all-clear.
func (r *SituationReport) ResultStatus() string {
	if !r.Comparable || len(r.Gaps) > 0 || r.Summary.Blind+r.Summary.Unverified > 0 || r.Summary.Targets == 0 {
		return "partial"
	}
	return "ok"
}

type situationBuilder struct {
	previous *MeasurementIndex
	report   SituationReport
	in       SituationInput
	sites    map[string]*SituationSite
	members  map[string]fleetMember
	index    *MeasurementIndex
}

func (b *situationBuilder) site(key string) *SituationSite {
	if b.sites[key] == nil {
		b.sites[key] = &SituationSite{SiteKey: key, BlindSpots: map[string]int{}}
	}
	return b.sites[key]
}

// Situation builds the complete ordered result before any page enrichment.
func (v *View) Situation(ctx context.Context, in SituationInput) (SituationReport, error) {
	b := situationBuilder{in: in, sites: map[string]*SituationSite{}, members: map[string]fleetMember{}, index: v.Measurements(), previous: in.Before.Measurements()}
	r := &b.report
	*r = SituationReport{Source: in.Source, TrendStatus: "insufficient_rounds", SiteKey: in.SiteKey, Section: in.Section, Compare: in.Compare, Comparable: in.Comparable, Gaps: slices.Clone(in.Gaps), TrendGaps: slices.Clone(in.TrendGaps), Items: []SituationItem{}, Sites: []SituationSite{}, Recent: []RecentEvidence{}}
	if in.Source == "explicit" {
		r.TrendStatus = "explicit_pair"
	}
	if v == nil {
		return *r, nil
	}
	r.Batch, r.PublishedAt = v.Ledger.Batch, v.Ledger.At.UTC()
	for _, m := range v.population() {
		if err := ctx.Err(); err != nil {
			return SituationReport{}, err
		}
		if in.SiteKey != "" && in.SiteKey != m.site {
			continue
		}
		b.members[m.host] = m
		b.cover(m)
	}
	for _, recent := range in.Recent {
		if err := ctx.Err(); err != nil {
			return SituationReport{}, err
		}
		if e := recent.recentEvidence(in, r.PublishedAt); e.Targets != 0 {
			r.Recent = append(r.Recent, e)
		}
	}
	if in.Current != nil {
		if in.Section == "all" || in.Section == "findings" {
			r.Items = make([]SituationItem, 0, len(in.Current.Ranked))
		}
		b.findings()
	}
	if err := b.observe(ctx); err != nil {
		return SituationReport{}, err
	}
	for _, s := range b.sites {
		r.Sites = append(r.Sites, *s)
	}
	slices.SortFunc(r.Sites, func(a, b SituationSite) int {
		return cmp.Or(cmp.Compare(b.Urgent, a.Urgent), cmp.Compare(b.Worse+b.New, a.Worse+a.New), cmp.Compare(b.Blind, a.Blind), cmp.Compare(b.Watching, a.Watching), cmp.Compare(a.SiteKey, b.SiteKey))
	})
	slices.SortFunc(r.Items, func(a, b SituationItem) int {
		return cmp.Or(
			cmp.Compare(a.bucket(), b.bucket()), cmp.Compare(a.Priority, b.Priority),
			priority.CompareImportance(a.Importance, b.Importance), cmp.Compare(a.SiteKey, b.SiteKey),
			cmp.Compare(a.DeviceKey, b.DeviceKey), cmp.Compare(a.Port, b.Port),
			cmp.Compare(a.Rule, b.Rule), cmp.Compare(a.Change, b.Change), cmp.Compare(a.Metric, b.Metric),
			a.ObservedAt.Compare(b.ObservedAt),
		)
	})
	r.SiteCount, r.Total = len(r.Sites), len(r.Items)
	if r.Section == "sites" {
		r.Total = r.SiteCount
	}
	slices.Sort(r.Gaps)
	r.Gaps = slices.Compact(r.Gaps)
	args := map[string]any{"batch": r.Batch}
	if in.SiteKey != "" {
		args["site-key"] = in.SiteKey
	}
	r.NextActions = []Action{{Operation: "swtele.telemetry.coverage", Arguments: args}}
	return *r, nil
}

func (i *SituationItem) bucket() int {
	switch {
	case i.Change == "resolved":
		return 6
	case i.Change == "observation":
		return 5
	case i.Priority <= priority.P1 && (i.Change == "worse" || i.Change == "new"):
		return 0
	case i.Priority <= priority.P1:
		return 1
	case i.Change == "worse" || i.Change == "new":
		return 2
	case i.Change == "incomparable":
		return 4
	default:
		return 3
	}
}

func (b *situationBuilder) cover(m fleetMember) {
	s := b.site(m.site)
	s.Targets++
	b.report.Summary.Targets++
	blind := false
	if m.gap != "" {
		s.BlindSpots[m.gap]++
		blind = true
	} else {
		dims := []evidence.Dimension{swtele.DimInterfaces, swtele.DimNeighbors}
		if len(m.d.Aggregates) > 0 {
			dims = append(dims, swtele.DimAggregates)
		}
		for _, dim := range dims {
			if gap, _ := m.observation(b.index, dim, b.in.Window); gap != "" {
				s.BlindSpots[string(dim)+"."+gap]++
				blind = true
			}
		}
	}
	if blind {
		s.Blind++
		b.report.Summary.Blind++
	}
}

func (v *View) recentEvidence(in SituationInput, baseline time.Time) RecentEvidence {
	e := RecentEvidence{Batch: v.Ledger.Batch, PublishedAt: v.Ledger.At.UTC(), Kind: "publication", Dimensions: map[string]int{}, Gaps: map[string]int{}}
	if v.Manifest.Refreshed != nil {
		e.Kind = "refresh"
	} else if v.Manifest.SourceHosts != nil {
		e.Kind = "scoped"
	}
	x := v.Measurements()
	dims := TelemetryDimensions()
	for _, m := range v.population() {
		if in.SiteKey != "" && m.site != in.SiteKey {
			continue
		}
		e.Targets++
		if m.gap != "" {
			e.Gaps[m.gap]++
			continue
		}
		fresh := false
		for _, dim := range dims {
			gap, at := m.observation(x, dim, in.Window)
			switch {
			case gap == "not_requested" || gap == "inherited":
				continue
			case gap != "":
				e.Gaps[gap]++
			case at.After(baseline):
				e.Dimensions[string(dim)]++
				fresh = true
			default:
				e.Gaps["not_newer"]++
			}
		}
		if fresh {
			e.FreshDevices++
		}
	}
	return e
}

func (b *situationBuilder) findings() {
	in := b.in
	muted, folded := map[string]bool{}, map[string]bool{}
	for _, d := range in.Decisions {
		muted[d.Key] = d.SilenceID != "" || d.Disposition == alert.Silenced
		folded[d.Key] = d.Disposition == alert.Grouped || d.Disposition == alert.Inhibited
	}
	seen := map[string]bool{}
	for _, x := range in.Current.Ranked {
		if muted[x.Issue.Key] {
			b.count(x.Issue, "silenced")
			continue
		}
		if folded[x.Issue.Key] && x.Issue.Priority > priority.P1 {
			b.count(x.Issue, "folded")
			continue
		}
		change := cmp.Or(in.Changes[x.Issue.Key], "incomparable")
		if in.Comparable && linkIssue(x) {
			switch DutyState(in.Past, alert.Record{Issue: x.Issue}) {
			case alert.New:
				change = "new"
			case alert.Escalated:
				change = "worse"
			case alert.Ongoing:
				change = "persistent"
			}
		}
		if !in.Comparable || !b.fresh(x) {
			change = "incomparable"
		}
		if !seen[x.Issue.Generation] {
			b.count(x.Issue, "affected")
			seen[x.Issue.Generation] = true
		}
		b.addFinding(x, change)
	}
	if in.Past == nil {
		return
	}
	for _, x := range in.Past.Ranked {
		if _, ok := in.Current.Index[x.Issue.Key]; ok {
			continue
		}
		change := "incomparable"
		if in.Comparable && b.fresh(x) && (in.Changes[x.Issue.Key] == "resolved" || linkIssue(x) && in.Current.Cleared(x.Issue, false)) {
			change = "resolved"
		}
		b.addFinding(x, change)
	}
}

func linkIssue(x Ranked) bool {
	return x.Finding.Rule == priority.LinkDown || x.Finding.Rule == priority.AggregateDown
}

func (b *situationBuilder) fresh(x Ranked) bool {
	m, ok := b.members[x.Issue.Mgmt]
	if !ok || m.gap != "" || m.key != x.Issue.Generation {
		return false
	}
	dims := b.in.Current.dimensions(x.Finding)
	if len(dims) == 0 || !b.proven(m.d, dims) {
		return false
	}
	if raw := fieldValue(x.Finding, "peer_mgmt"); raw != "" {
		ip, err := netip.ParseAddr(raw)
		if err != nil || !b.proven(b.index.view.Ledger.ByMgmt(ip), dims) {
			return false
		}
	}
	return true
}

func (b *situationBuilder) proven(d *swtele.Device, dims []evidence.Dimension) bool {
	if d == nil || b.previous == nil {
		return false
	}
	old := b.previous.view.Ledger.ByMgmt(d.Identity.Mgmt)
	if old == nil || !d.SameObservation(old.Identity) || b.index.hardwareChanged(d, b.previous, old) {
		return false
	}
	for _, dim := range dims {
		now, prior := b.index.Ref(d, "", dim), b.previous.Ref(old, "", dim)
		if b.in.Window.gap(now) != "" || prior.Gap != "" || prior.Source == string(cache.SourceReused) || !now.ObservedAt.After(prior.ObservedAt) {
			return false
		}
	}
	return true
}

func (b *situationBuilder) count(x alert.Issue, change string) {
	m, ok := b.members[x.Mgmt]
	if !ok {
		return
	}
	for _, c := range []*SituationCounts{&b.site(m.site).SituationCounts, &b.report.Summary} {
		switch change {
		case "silenced":
			c.Silenced++
		case "folded":
			c.Folded++
		case "affected":
			c.Affected++
		case "urgent":
			c.Urgent++
		case "new":
			c.New++
		case "worse":
			c.Worse++
		case "persistent":
			c.Persistent++
		case "improved":
			c.Improved++
		case "resolved":
			c.Resolved++
		default:
			c.Unverified++
		}
	}
}

func (b *situationBuilder) addFinding(x Ranked, change string) {
	m, ok := b.members[x.Issue.Mgmt]
	if !ok || m.key != x.Issue.Generation {
		return
	}
	b.count(x.Issue, change)
	if x.Issue.Priority <= priority.P1 && change != "resolved" {
		b.count(x.Issue, "urgent")
	}
	if b.in.Section == "sites" || b.in.Section == "observations" {
		return
	}
	rule := string(x.Finding.Rule)
	port := PublicPort(x.Issue.Port)
	var metric string
	if names := diagnosis.MetricsForFinding(x.Finding); len(names) == 1 && MeasurementNeedsPort(names[0]) == (port != "") {
		metric = names[0]
	}
	if _, ok := b.in.Current.catalog.Lookup(x.Finding.Rule); !ok && !linkIssue(x) {
		rule = "other"
	}
	item := SituationItem{SiteKey: m.site, Role: m.role, DeviceKey: m.key, Port: port, Metric: metric, Rule: rule, Priority: x.Issue.Priority, Importance: x.Rank.Importance, Critical: x.Issue.Critical, Change: change, ObservedAt: x.Issue.ObservedAt.UTC()}
	if change == "resolved" {
		dims := b.in.Current.dimensions(x.Finding)
		samples := sampleClocks(m.d, dims)
		if addr, err := netip.ParseAddr(fieldValue(x.Finding, "peer_mgmt")); err == nil {
			samples = append(samples, sampleClocks(b.index.view.Ledger.ByMgmt(addr), dims)...)
		}
		basis := "rule_cleared"
		switch x.Finding.Rule {
		case priority.LinkDown:
			basis = "interface_up"
		case priority.AggregateDown:
			basis = "aggregate_available"
		}
		item.Verification = &SituationVerification{PreviousAt: item.ObservedAt, Dimensions: dims, Basis: basis}
		item.ObservedAt = observationTime(m.d, samples)
	}
	b.report.Items = append(b.report.Items, item)
}

// Page limits graph traversal to the visible page. Sites have their own
// section for pagination even when an incident storm fills the first page.
func (r *SituationReport) Page(v *View, start, end int) {
	if r.Section == "sites" {
		r.Sites = r.Sites[start:end]
		return
	}
	r.Sites = r.Sites[:min(5, len(r.Sites))]
	r.Items = r.Items[start:end]
	if len(r.Items) == 0 {
		return
	}
	obs := v.networkEvidence()
	devices := map[string]*swtele.Device{}
	for _, d := range v.Ledger.Devices() {
		devices[swtele.ObservationKey(d.Identity)] = d
	}
	for j := range r.Items {
		i := &r.Items[j]
		d := devices[i.DeviceKey]
		if d == nil {
			continue
		}
		i.populate(v, d, obs, r)
	}
}

func (i *SituationItem) populate(v *View, d *swtele.Device, obs networkEvidence, r *SituationReport) {
	args := map[string]any{"batch": r.Batch, "device-key": i.DeviceKey}
	if i.Port != "" {
		args["port"] = i.Port
	}
	if i.Metric != "" && i.Metric != "active_members" {
		q := maps.Clone(args)
		q["metric"] = i.Metric
		if r.Compare != "" && (r.Comparable || i.Change == "observation") {
			q["compare"] = r.Compare
		}
		i.NextActions = append(i.NextActions, Action{"swtele.measurement", q})
	}
	if i.Change == "resolved" {
		// The incident has cleared. Offer only the measurements and
		// coverage that support this verification, never remediation.
		if i.Verification != nil {
			if i.Verification.Basis == "aggregate_available" && i.Port != "" {
				i.NextActions = append(i.NextActions, Action{"swtele.redundancy", args})
			}
			for _, dim := range i.Verification.Dimensions {
				q := map[string]any{"batch": r.Batch, "device-key": i.DeviceKey, "dimension": string(dim)}
				i.NextActions = append(i.NextActions, Action{"swtele.telemetry.coverage", q})
			}
		}
		return
	}
	if i.Change != "observation" && i.Port != "" {
		e := v.exposure(obs, d, i.Port, 1)
		i.Impact = &SituationImpact{e.Devices, e.Ports, e.PotentialMACs, e.Gaps}
	}
	if i.Metric == "active_members" {
		i.NextActions = append(i.NextActions, Action{"swtele.redundancy", args})
		return
	}
	if i.Port == "" && len(i.NextActions) > 0 {
		return
	}
	ops := []string{"impact", "dependencies", "redundancy"}
	if i.Port != "" {
		ops = append(ops, "intent", "drift")
	}
	for _, op := range ops {
		i.NextActions = append(i.NextActions, Action{"swtele." + op, maps.Clone(args)})
	}
}
