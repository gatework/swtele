package bootstrap

import (
	"context"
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
	now := time.Now
	if a.r.App.Now != nil {
		now = a.r.App.Now
	}
	cutoff := now().UTC().AddDate(0, 0, -a.r.ArchiveRetention().EndpointDays)
	files, err := a.fileAttachments(ctx, ip, mac, from, to, cutoff)
	if err != nil {
		return nil, err
	}
	var result []locate.Sighting
	var indexed bool
	err = sqlite.ReadHistory(ctx, a.r.database(), func(h *sqlite.History) error {
		indexed = true
		var err error
		result, err = h.WindowAttachmentsWithFiles(ctx, ip, mac, from, to, func(p sqlite.BatchPoint) ([]locate.Sighting, error) {
			v, err := a.view(ctx, archivePoint{BatchPoint: p})
			if err != nil {
				return nil, err
			}
			if err := h.RestoreAttachmentTimes(ctx, p.ID, v.Ledger); err != nil {
				return nil, err
			}
			return a.r.archiveEndpointRows(ctx, v, ip, mac, cutoff)
		}, files)
		return err
	})
	if err == nil && !indexed {
		result = sqlite.OrderedAttachments(files)
	}
	return result, err
}

func (a ArchiveReader) fileAttachments(ctx context.Context, ip, mac string, from, to, cutoff time.Time) ([]sqlite.PublishedSighting, error) {
	points, err := a.points(ctx)
	if err != nil {
		return nil, err
	}
	var files []sqlite.PublishedSighting
	for _, p := range points {
		if p.indexed || !p.Detail {
			continue
		}
		obs, err := a.replayEndpoints(ctx, p, ip, mac, false)
		if err != nil {
			return nil, err
		}
		for _, s := range obs {
			if !s.ObservedAt.Before(cutoff) && !s.ObservedAt.Before(from) && (to.IsZero() || s.ObservedAt.Before(to)) && matchesEndpoint(s, ip, mac) {
				files = append(files, sqlite.PublishedSighting{Batch: p.ID, Published: p.At, Sighting: s})
			}
		}
	}
	return files, nil
}

// Samples reads recorded identities and raw observations, including retired devices.
func (a ArchiveReader) Samples(ctx context.Context, m metrics.Metric, from, to time.Time, f workflow.MetricFilter) ([]metrics.Series, error) {
	return archiveRead(ctx, a.r.database(), func(h *sqlite.History) ([]metrics.Series, error) { return h.Samples(ctx, m, from, to, f) })
}

// Daily reads retained UTC-day aggregates, including rollover after raw data expires.
func (a ArchiveReader) Daily(ctx context.Context, m metrics.Metric, from, to time.Time, f workflow.MetricFilter) ([]workflow.DailyMetric, error) {
	return archiveRead(ctx, a.r.database(), func(h *sqlite.History) ([]workflow.DailyMetric, error) { return h.Daily(ctx, m, from, to, f) })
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
		if len(s.Associations) > 0 && (s.Level == "wireless_ap" || s.Level == "vpc") {
			return false
		}
		if s.Confidence == locate.Ambiguous && s.VPC == nil && slices.ContainsFunc(s.Bindings, func(b locate.Binding) bool { return fresh(b.Mgmt, swtele.DimARP) }) {
			return false
		}
		if s.Mgmt != "" {
			d := v.Ledger.Device(s.Mgmt)
			return d == nil || !fresh(s.Mgmt, swtele.DimMAC) || !d.Coverage.Complete(swtele.DimMAC)
		}
		return len(s.Associations) == 0 && !slices.ContainsFunc(s.Ports, func(p locate.Port) bool { return fresh(p.Mgmt, swtele.DimMAC) })
	})
}

// EndpointRecords reads the endpoint history knowable at this publication.
func (a ArchiveReader) EndpointRecords(ctx context.Context, through ledger.Manifest) ([]locate.Record, error) {
	return a.r.EndpointRecords(ctx, through.Batch, "", "")
}
