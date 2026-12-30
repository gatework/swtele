package workflow

import (
	"context"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/metrics"
	"github.com/gatework/swtele/priority"
)

// Only a contiguous suffix ending at the regular baseline is evidence for
// watch-list observations. A rejected interval cannot be jumped over.
func (b *situationBuilder) observe(ctx context.Context) error {
	var indexes []*MeasurementIndex
	for _, v := range b.in.History {
		if v == nil || len(indexes) == 0 && v.Ledger.Batch != b.report.Batch {
			break
		}
		indexes = append(indexes, v.Measurements())
		b.report.TrendBatches = append(b.report.TrendBatches, v.Ledger.Batch)
	}
	if len(indexes) < 3 {
		return nil
	}
	b.report.TrendStatus = "evaluated"
	for _, m := range b.members {
		if err := ctx.Err(); err != nil {
			return err
		}
		if m.gap != "" {
			continue
		}
		b.watchMetrics(indexes, m)
		if len(m.d.Aggregates) > 0 {
			b.aggregateTrend(indexes, m)
		}
	}
	return nil
}

func (b *situationBuilder) watchMetrics(indexes []*MeasurementIndex, m fleetMember) {
	for _, metric := range metrics.Metrics() {
		if metric == metrics.InBPS || metric == metrics.OutBPS {
			continue
		}
		if gap, _ := m.observation(b.index, metric.Dimension(), b.in.Window); gap != "" {
			continue
		}
		if metric == metrics.Util || metric == metrics.Rx {
			if gap, _ := m.observation(b.index, swtele.DimInterfaces, b.in.Window); gap != "" {
				continue
			}
		}
		if !metric.PortLevel() {
			b.measureTrend(indexes, m, "", metric)
			continue
		}
		for _, i := range m.d.Interfaces.All() {
			if PublicPort(i.Name) == "" {
				continue
			}
			c, g := metric.ReadPort(i)
			if c.OK || g.OK {
				b.measureTrend(indexes, m, i.Name, metric)
			}
		}
	}
}

func (b *situationBuilder) measureTrend(xs []*MeasurementIndex, m fleetMember, port string, metric metrics.Metric) {
	n := 1
	direction := "rising"
	if metric == metrics.Rx {
		direction = "falling"
	}
	for i, x := range xs[:len(xs)-1] {
		d := x.view.Ledger.ByMgmt(m.d.Identity.Mgmt)
		if d == nil || !m.d.SameObservation(d.Identity) {
			break
		}
		sample := x.Read(d, port, string(metric), xs[i+1])
		if sample.Status != "compared" || sample.Previous.Source == string(cache.SourceReused) {
			break
		}
		if metric == metrics.Util || metric == metrics.Rx {
			old := xs[i+1].view.Ledger.ByMgmt(d.Identity.Mgmt)
			if !freshLink(x, d, port) || !freshLink(xs[i+1], old, port) || d.SampleInterval(old, swtele.DimInterfaces) <= 0 {
				break
			}
			if metric == metrics.Rx && (d.Interfaces.Get(port).Optics.Inventory.Serial == "" || old.Interfaces.Get(port).Optics.Inventory.Serial == "") {
				break
			}
		}
		if sample.Delta != nil && *sample.Delta == 0 || sample.Change != nil && (direction == "rising" && *sample.Change <= 0 || direction == "falling" && *sample.Change >= 0) {
			break
		}
		n++
	}
	b.watch(m, port, string(metric), direction, n, m.d.CollectedAt(metric.Dimension()))
}

func freshLink(x *MeasurementIndex, d *swtele.Device, port string) bool {
	r := x.Ref(d, port, swtele.DimInterfaces)
	return r.Gap == "" && r.Source != string(cache.SourceReused)
}

func (b *situationBuilder) aggregateTrend(xs []*MeasurementIndex, m fleetMember) {
	if gap, _ := m.observation(b.index, swtele.DimAggregates, b.in.Window); gap != "" {
		return
	}
	if gap, _ := m.observation(b.index, swtele.DimInterfaces, b.in.Window); gap != "" {
		return
	}
	var counts []map[string]int
	var newer *swtele.Device
	for j, x := range xs {
		d := x.view.Ledger.ByMgmt(m.d.Identity.Mgmt)
		if d == nil || !m.d.SameObservation(d.Identity) || !freshLink(x, d, "") {
			break
		}
		a := x.Ref(d, "", swtele.DimAggregates)
		if a.Gap != "" || a.Source == string(cache.SourceReused) {
			break
		}
		if newer != nil && (newer.SampleInterval(d, swtele.DimAggregates) <= 0 || newer.SampleInterval(d, swtele.DimInterfaces) <= 0 ||
			xs[j-1].hardwareChanged(newer, x, d) || !xs[j-1].view.Ledger.At.After(x.view.Ledger.At)) {
			break
		}
		counts = append(counts, priority.ActiveMembers(d, x.observed.round, x.view.Manifest.ObservationSkew))
		newer = d
	}
	for _, a := range m.d.Aggregates {
		if PublicPort(a.Name) == "" {
			continue
		}
		n, last := 0, 0
		for _, c := range counts {
			next, ok := c[swtele.InterfaceKey(a.Name)]
			if !ok || n > 0 && next <= last {
				break
			}
			n++
			last = next
		}
		b.watch(m, a.Name, "active_members", "falling", n, m.d.CollectedAt(swtele.DimAggregates))
	}
}

func (b *situationBuilder) watch(m fleetMember, port, metric, direction string, n int, at time.Time) {
	if n < 3 {
		return
	}
	b.report.Summary.Watching++
	b.site(m.site).Watching++
	if b.in.Section == "sites" || b.in.Section == "findings" {
		return
	}
	b.report.Items = append(b.report.Items, SituationItem{SiteKey: m.site, Role: m.role, DeviceKey: m.key, Port: port, Change: "observation", Metric: metric, Direction: direction, Rounds: n, ObservedAt: at.UTC()})
}
