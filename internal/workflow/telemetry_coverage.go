package workflow

import (
	"cmp"
	"context"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
)

// EvidenceWindow uses acquisition times, never the publication time as a substitute.
type EvidenceWindow struct {
	Now time.Time
	TTL map[evidence.Dimension]time.Duration
}

func (w EvidenceWindow) gap(ref ObservationRef) string {
	switch {
	case ref.Gap != "":
		return ref.Gap
	case ref.ObservedAt.IsZero() || ref.ObservedAt.After(w.Now):
		return "invalid_evidence_time"
	case w.TTL[ref.Dimension] > 0 && w.Now.Sub(ref.ObservedAt) > w.TTL[ref.Dimension]:
		return "stale"
	case ref.Source == string(cache.SourceReused):
		return "reused"
	}
	return ""
}

// TelemetryFilter restricts a report to safe identifiers.
type TelemetryFilter struct {
	SiteKey   string             `json:"site_key,omitempty"`
	Role      string             `json:"role,omitempty"`
	DeviceKey string             `json:"device_key,omitempty"`
	Dimension evidence.Dimension `json:"dimension,omitempty"`
}

type fleetMember struct {
	host, key, site, role, gap string
	d                          *swtele.Device
}

func (f TelemetryFilter) matches(m fleetMember) bool {
	return (f.SiteKey == "" || f.SiteKey == m.site) && (f.Role == "" || f.Role == m.role) && (f.DeviceKey == "" || f.DeviceKey == m.key)
}

// Start with the attempted population. Inherited models do not increase the
// denominator, and missing models must not remove failed devices from it.
func (v *View) population() []fleetMember {
	m := v.Manifest
	ids := maps.Clone(m.Unavailable)
	if ids == nil {
		ids = map[string]device.Device{}
	}
	hosts, failed := m.SourceHosts, m.Failed
	if hosts == nil {
		hosts = m.Devices
	}
	if m.Refreshed != nil {
		hosts, failed = m.Refreshed.Hosts, m.Refreshed.Failed
	}
	members := map[string]bool{}
	for _, group := range [][]string{hosts, failed, m.Unsupported} {
		for _, h := range group {
			members[h] = true
		}
	}
	for _, rc := range m.Receipts {
		h := rc.Device.Mgmt.String()
		ids[h] = rc.Device
		if m.Refreshed == nil && m.SourceHosts == nil {
			members[h] = true
		}
	}
	if m.Refreshed == nil && m.SourceHosts == nil {
		for h := range ids {
			members[h] = true
		}
	}
	round := m.Round()
	out := make([]fleetMember, 0, len(members))
	for _, h := range slices.Sorted(maps.Keys(members)) {
		ip, _ := netip.ParseAddr(h)
		d := v.Ledger.ByMgmt(ip)
		id := ids[h]
		if !id.Mgmt.IsValid() {
			id = m.Index[h].Identity
		}
		gap := round.HostGap(h)
		if d != nil {
			if id.Mgmt.IsValid() && !d.SameObservation(id) {
				gap = "identity_mismatch"
			} else {
				id = d.Identity
			}
		} else if gap == "" || gap == "out_of_scope" {
			gap = "device_missing"
		}
		var key string
		if id.Mgmt.IsValid() {
			key = swtele.ObservationKey(id)
		}
		out = append(out, fleetMember{h, key, SiteKey(id.Site), PublicRole(id.Role), gap, d})
	}
	return out
}

func (m fleetMember) observation(x *MeasurementIndex, dim evidence.Dimension, w EvidenceWindow) (string, time.Time) {
	if m.gap != "" {
		return m.gap, time.Time{}
	}
	ref := x.Ref(m.d, "", dim)
	if ref.Gap == "not_requested" && m.d.Coverage.Status(dim).Complete() && x.view.Manifest.Refreshed != nil && !ref.ObservedAt.IsZero() {
		return "inherited", ref.ObservedAt
	}
	return w.gap(ref), ref.ObservedAt
}

// CoverageGroup counts each attempted device once per dimension. Examples
// are bounded and never include missing or ambiguous identity substitutes.
type CoverageGroup struct {
	SiteKey      string             `json:"site_key"`
	Role         string             `json:"role"`
	Dimension    evidence.Dimension `json:"dimension"`
	Targets      int                `json:"targets"`
	Fresh        int                `json:"fresh"`
	Gaps         map[string]int     `json:"gaps,omitempty"`
	LastObserved time.Time          `json:"last_observed_at,omitzero"`
	Examples     []string           `json:"gap_device_keys,omitempty"`
}

// TelemetryCoverage keeps fleet counts independent of pagination.
type TelemetryCoverage struct {
	Batch   string          `json:"batch"`
	Filter  TelemetryFilter `json:"filter"`
	Targets int             `json:"targets"`
	Gaps    int             `json:"gap_observations"`
	Cursor  string          `json:"cursor"`
	Total   int             `json:"total"`
	Items   []CoverageGroup `json:"items"`
}

// ResultStatus includes missing evidence even when only complete rows are on this page.
func (r TelemetryCoverage) ResultStatus() string {
	if r.Gaps > 0 || r.Targets == 0 {
		return "partial"
	}
	return "ok"
}

// CoverageBySite distinguishes missing data from confirmed complete observations.
func (v *View) CoverageBySite(ctx context.Context, f TelemetryFilter, w EvidenceWindow) (TelemetryCoverage, error) {
	r := TelemetryCoverage{Batch: v.Ledger.Batch, Filter: f, Items: []CoverageGroup{}}
	dims := TelemetryDimensions()
	if f.Dimension != "" {
		dims = []evidence.Dimension{f.Dimension}
	}
	x := v.Measurements()
	type group struct {
		site, role string
		dim        evidence.Dimension
	}
	idx := map[group]*CoverageGroup{}
	for _, m := range v.population() {
		if err := ctx.Err(); err != nil {
			return TelemetryCoverage{}, err
		}
		if !f.matches(m) {
			continue
		}
		r.Targets++
		for _, dim := range dims {
			k := group{m.site, m.role, dim}
			g := idx[k]
			if g == nil {
				g = &CoverageGroup{SiteKey: k.site, Role: k.role, Dimension: dim, Gaps: map[string]int{}}
				idx[k] = g
			}
			g.Targets++
			gap, at := m.observation(x, dim, w)
			if at.After(g.LastObserved) && !at.After(w.Now) {
				g.LastObserved = at
			}
			if gap == "" {
				g.Fresh++
				continue
			}
			r.Gaps++
			g.Gaps[gap]++
			if len(g.Examples) < 3 && m.key != "" && gap != "identity_mismatch" {
				g.Examples = append(g.Examples, m.key)
			}
		}
	}
	for _, g := range idx {
		r.Items = append(r.Items, *g)
	}
	slices.SortFunc(r.Items, func(a, b CoverageGroup) int {
		return cmp.Or(cmp.Compare(b.Targets-b.Fresh, a.Targets-a.Fresh), cmp.Compare(a.SiteKey, b.SiteKey), cmp.Compare(a.Role, b.Role), cmp.Compare(a.Dimension, b.Dimension))
	})
	r.Total = len(r.Items)
	return r, nil
}
