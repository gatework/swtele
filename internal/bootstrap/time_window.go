package bootstrap

import (
	"cmp"
	"context"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/netops/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/sqlite"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/metrics"
)

// Attachments reads published endpoint observations within the half-open interval.
func (a ArchiveReader) Attachments(ctx context.Context, ip, mac string, from, to time.Time) ([]locate.Sighting, error) {
	return archiveRead(ctx, a.r.Data, func(h *sqlite.History) ([]locate.Sighting, error) {
		return h.WindowAttachments(ctx, ip, mac, from, to, func(p sqlite.BatchPoint) ([]locate.Sighting, error) {
			v, err := a.view(ctx, archivePoint{BatchPoint: p})
			if err != nil {
				return nil, err
			}
			if err := h.RestoreAttachmentTimes(ctx, p.ID, v.Ledger); err != nil {
				return nil, err
			}
			now := time.Now
			if a.r.App.Now != nil {
				now = a.r.App.Now
			}
			cutoff := now().UTC().AddDate(0, 0, -a.r.ArchiveRetention().EndpointDays)
			opts := locate.Options{TrunkLimit: a.r.Config.TrunkLimit, MaxSkew: cmp.Or(v.Manifest.ObservationSkew, a.r.Config.ObservationSkew, 30*time.Minute)}
			addr, _ := netip.ParseAddr(ip)
			hw, _ := swtele.ParseMAC(mac)
			rows := locate.New(v.Ledger, v.Graph, opts).ObservationsFor(addr, hw)
			return observedWindow(v, rows, cutoff), nil
		})
	})
}

// Samples reads recorded identities and raw observations, including retired devices.
func (a ArchiveReader) Samples(ctx context.Context, m metrics.Metric, from, to time.Time, f workflow.MetricFilter) ([]metrics.Series, error) {
	return archiveRead(ctx, a.r.Data, func(h *sqlite.History) ([]metrics.Series, error) { return h.Samples(ctx, m, from, to, f) })
}

// Daily reads retained UTC-day aggregates, including rollover after raw data expires.
func (a ArchiveReader) Daily(ctx context.Context, m metrics.Metric, from, to time.Time, f workflow.MetricFilter) ([]workflow.DailyMetric, error) {
	return archiveRead(ctx, a.r.Data, func(h *sqlite.History) ([]workflow.DailyMetric, error) { return h.Daily(ctx, m, from, to, f) })
}

// Rebuild older wired projections from the original publication. Inherited or
// incomplete observations do not establish a new attachment in a partial round.
func observedWindow(v *workflow.View, rows []locate.Sighting, cutoff time.Time) []locate.Sighting {
	round := v.Manifest.Refreshed
	fresh := func(host string, dim evidence.Dimension) bool {
		return round == nil || slices.Contains(round.Hosts, host) && (len(round.Dims) == 0 || slices.Contains(round.Dims, dim))
	}
	return slices.DeleteFunc(rows, func(s locate.Sighting) bool {
		if s.ObservedAt.IsZero() || s.ObservedAt.Before(cutoff) {
			return true
		}
		if s.Confidence == locate.Ambiguous && s.VPC == nil && slices.ContainsFunc(s.Bindings, func(b locate.Binding) bool { return fresh(b.Mgmt, swtele.DimARP) }) {
			return false
		}
		if s.Mgmt != "" {
			d := v.Ledger.Device(s.Mgmt)
			return d == nil || !fresh(s.Mgmt, swtele.DimMAC) || !d.Coverage.Complete(swtele.DimMAC)
		}
		return !slices.ContainsFunc(s.Ports, func(p locate.Port) bool { return fresh(p.Mgmt, swtele.DimMAC) })
	})
}

// EndpointRecords applies the publication cutoff before grouping sightings into moves.
func (a ArchiveReader) EndpointRecords(ctx context.Context, through ledger.Manifest) ([]locate.Record, error) {
	points, err := a.points(ctx)
	if err != nil {
		return nil, err
	}
	var fallback []archivePoint
	for _, p := range points {
		if p.At.After(through.At) || p.At.Equal(through.At) && p.ID > through.Batch {
			break
		}
		if !p.indexed && p.Detail {
			fallback = append(fallback, p)
		}
	}
	events, err := archiveRead(ctx, a.r.Data, func(h *sqlite.History) ([]sqlite.PublishedSighting, error) { return h.SightingsThrough(ctx, through) })
	if err != nil {
		return nil, err
	}
	for _, p := range fallback {
		v, err := a.view(ctx, p)
		if err != nil {
			return nil, err
		}
		for _, s := range v.Sightings(locate.Options{TrunkLimit: a.r.Config.TrunkLimit, MaxSkew: v.Manifest.ObservationSkew}) {
			if !s.ObservedAt.After(through.At) {
				events = append(events, sqlite.PublishedSighting{Batch: p.ID, Published: p.At, Sighting: s})
			}
		}
	}
	slices.SortStableFunc(events, func(x, y sqlite.PublishedSighting) int {
		return cmp.Or(x.Sighting.ObservedAt.Compare(y.Sighting.ObservedAt), x.Published.Compare(y.Published), cmp.Compare(x.Batch, y.Batch))
	})
	index := map[locate.EndpointKey]int{}
	var records []locate.Record
	for _, event := range events {
		k := event.Sighting.Key()
		i, ok := index[k]
		if !ok {
			i = len(records)
			index[k] = i
			records = append(records, locate.Record{})
		}
		records[i].Observe(event.Sighting, event.Batch)
	}
	return records, nil
}
