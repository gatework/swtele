package workflow

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/metrics"
)

// TelemetrySummary separates attempted devices from the number of known
// ports. A missing host does not imply either zero traffic or one missing port.
type TelemetrySummary struct {
	Batch         string                 `json:"batch"`
	Compare       string                 `json:"compare,omitempty"`
	Filter        TelemetryFilter        `json:"filter"`
	Port          string                 `json:"port,omitempty"`
	Metric        metrics.Metric         `json:"metric"`
	Unit          string                 `json:"unit"`
	Scope         string                 `json:"scope"`
	RankBy        string                 `json:"rank_by"`
	Order         string                 `json:"order"`
	Targets       int                    `json:"targets"`
	DeviceGaps    map[string]int         `json:"device_gaps,omitempty"`
	Candidates    int                    `json:"candidates"`
	Observed      int                    `json:"observed"`
	Fresh         int                    `json:"fresh"`
	FreshnessGaps map[string]int         `json:"freshness_gaps,omitempty"`
	Gaps          map[string]int         `json:"gaps,omitempty"`
	Distribution  *TelemetryDistribution `json:"distribution,omitempty"`
	Cursor        string                 `json:"cursor"`
	Total         int                    `json:"total"`
	Items         []TelemetrySummaryItem `json:"items"`
}

// TelemetryDistribution uses nearest ranks over the full selection. Large
// counter values use Exact for their lossless representation. The enclosing
// distribution is absent when there are no comparable samples.
type TelemetryDistribution struct {
	Min   float64           `json:"min"`
	P50   float64           `json:"p50"`
	P95   float64           `json:"p95"`
	Max   float64           `json:"max"`
	Exact map[string]string `json:"exact,omitempty"`
}

// TelemetrySummaryItem carries only controlled identifiers and numeric evidence.
type TelemetrySummaryItem struct {
	DeviceKey      string    `json:"device_key"`
	SiteKey        string    `json:"site_key"`
	Role           string    `json:"role"`
	Port           string    `json:"port,omitempty"`
	ObservedAt     time.Time `json:"observed_at"`
	Freshness      string    `json:"freshness"`
	WindowSeconds  float64   `json:"window_seconds,omitempty"`
	Counter        *uint64   `json:"counter,omitempty"`
	CounterText    string    `json:"counter_text,omitempty"`
	Gauge          *float64  `json:"gauge,omitempty"`
	ElapsedSeconds float64   `json:"elapsed_seconds,omitempty"`
	Delta          *uint64   `json:"delta,omitempty"`
	DeltaText      string    `json:"delta_text,omitempty"`
	Change         *float64  `json:"change,omitempty"`
	NextActions    []Action  `json:"next_actions,omitempty"`
}

// ResultStatus applies to all candidates, including those outside the page.
func (r *TelemetrySummary) ResultStatus() string {
	if r.Total == 0 || len(r.DeviceGaps)+len(r.Gaps)+len(r.FreshnessGaps) > 0 {
		return "partial"
	}
	return "ok"
}

// SummarizeTelemetry ranks individual observations or valid changes between
// two explicit endpoints. Counts, quantiles and order are fixed before paging.
func (v *View) SummarizeTelemetry(ctx context.Context, f TelemetryFilter, m metrics.Metric, port string, before *View, w EvidenceWindow) (TelemetrySummary, error) {
	info := describeMetric(m)
	r := TelemetrySummary{Batch: v.Ledger.Batch, Filter: f, Metric: m, Port: port, Scope: info.Scope, Unit: m.Unit(), RankBy: "current", Order: "desc",
		DeviceGaps: map[string]int{}, Gaps: map[string]int{}, FreshnessGaps: map[string]int{}, Items: []TelemetrySummaryItem{}}
	if m == metrics.Rx {
		r.Order = "asc"
	}
	if before != nil {
		r.Compare = before.Ledger.Batch
		r.RankBy = info.CompareBy
	}
	x, old := v.Measurements(), before.Measurements()
	for _, d := range v.population() {
		if err := ctx.Err(); err != nil {
			return TelemetrySummary{}, err
		}
		if !f.matches(d) {
			continue
		}
		r.Targets++
		if d.gap != "" {
			r.DeviceGaps[d.gap]++
			continue
		}
		if port != "" || !m.PortLevel() {
			r.observe(d, port, x, old, w)
			continue
		}
		start := r.Candidates
		for _, i := range d.d.Interfaces.All() {
			if i.Kind != swtele.KindPhysical && i.Kind != swtele.KindAggregate {
				continue
			}
			r.observe(d, i.Name, x, old, w)
		}
		if start == r.Candidates {
			gap, _ := d.observation(x, m.Dimension(), w)
			r.DeviceGaps[cmp.Or(gap, "ports_missing")]++
		}
	}
	r.rank()
	return r, nil
}

// SelectPage allocates action arguments only for the returned rows.
func (r *TelemetrySummary) SelectPage(start, end int) {
	r.Items = r.Items[start:end]
	for n, item := range r.Items {
		args := map[string]any{"batch": r.Batch, "device-key": item.DeviceKey, "metric": string(r.Metric)}
		if item.Port != "" {
			args["port"] = item.Port
		}
		if r.Compare != "" {
			args["compare"] = r.Compare
		}
		r.Items[n].NextActions = []Action{{Operation: "swtele.measurement", Arguments: args}}
	}
}

func (r *TelemetrySummary) observe(d fleetMember, port string, x, old *MeasurementIndex, w EvidenceWindow) {
	r.Candidates++
	if r.Metric.PortLevel() && !swtele.ValidPortName(port) {
		r.Gaps["unrecognized_port"]++
		return
	}
	value := x.Read(d.d, port, string(r.Metric), old)
	c := value.Current
	if c.Gap != "" {
		r.Gaps[c.Gap]++
		return
	}
	if r.Metric.PortLevel() && !swtele.ValidPortName(c.Port) {
		r.Gaps["unrecognized_port"]++
		return
	}
	freshness := w.gap(c.ObservationRef)
	if freshness == "invalid_evidence_time" {
		r.Gaps[freshness]++
		return
	}
	r.Observed++
	if freshness == "" {
		r.Fresh++
		freshness = "fresh"
	} else {
		r.FreshnessGaps[freshness]++
	}
	if len(value.Gaps) > 0 {
		r.Gaps[value.Gaps[0]]++
		return
	}
	if old != nil && (r.Filter.SiteKey != "" || r.Filter.Role != "") {
		prev := old.view.Ledger.ByMgmt(d.d.Identity.Mgmt).Identity
		if !r.Filter.matches(fleetMember{site: SiteKey(prev.Site), role: PublicRole(prev.Role), key: d.key}) {
			r.Gaps["previous_out_of_scope"]++
			return
		}
	}
	r.Items = append(r.Items, TelemetrySummaryItem{DeviceKey: d.key, SiteKey: d.site, Role: d.role, Port: c.Port, ObservedAt: c.ObservedAt,
		Freshness: freshness, WindowSeconds: c.WindowSeconds, Counter: c.Counter, CounterText: c.CounterText, Gauge: c.Gauge,
		ElapsedSeconds: value.ElapsedSeconds, Delta: value.Delta, DeltaText: value.DeltaText, Change: value.Change})
}

func (i TelemetrySummaryItem) score() (uint64, float64) {
	switch {
	case i.Delta != nil:
		return *i.Delta, 0
	case i.Change != nil:
		return 0, *i.Change
	case i.Counter != nil:
		return *i.Counter, 0
	default:
		return 0, *i.Gauge
	}
}

func (r *TelemetrySummary) rank() {
	r.Total = len(r.Items)
	if r.Total == 0 {
		return
	}
	slices.SortFunc(r.Items, func(a, b TelemetrySummaryItem) int {
		ac, ag := a.score()
		bc, bg := b.score()
		diff := cmp.Or(cmp.Compare(ac, bc), cmp.Compare(ag, bg))
		if r.Order == "desc" {
			diff = -diff
		}
		return cmp.Or(diff, cmp.Compare(a.DeviceKey, b.DeviceKey), cmp.Compare(a.Port, b.Port))
	})
	dist := &TelemetryDistribution{}
	at := func(key string, index int) float64 {
		if r.Order == "desc" {
			index = r.Total - 1 - index
		}
		counter, gauge := r.Items[index].score()
		if !r.Metric.Counter() {
			return gauge
		}
		if exact := exactCounter(counter); exact != "" {
			if dist.Exact == nil {
				dist.Exact = map[string]string{}
			}
			dist.Exact[key] = exact
		}
		return float64(counter)
	}
	dist.Min, dist.P50 = at("min", 0), at("p50", (r.Total-1)/2)
	dist.P95, dist.Max = at("p95", r.Total-1-r.Total/20), at("max", r.Total-1)
	r.Distribution = dist
}
