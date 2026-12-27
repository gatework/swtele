package bootstrap

import (
	"context"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/sqlite"
	"github.com/gatework/swtele/history"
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

// metricWindow uses the same metric projection for retained files as backfill.
// Filter on sampling time inside the index: publication time can be much later.
func (a ArchiveReader) metricWindow(ctx context.Context, w sqlite.MetricWindow, visit func(*sqlite.History) error) error {
	points, err := a.points(ctx)
	if err != nil {
		return err
	}
	for _, p := range points {
		if !p.indexed && p.Detail {
			w.Pending = append(w.Pending, p.ID)
		}
	}
	if len(w.Pending) > 0 && a.r.boot.Managed() {
		w.TempDir = a.r.boot.TempDir(a.r.boot.EnvironmentName(a.r.Environment))
		if err := a.r.boot.CheckPath(w.TempDir); err != nil {
			return err
		}
	}
	w.Load = func(ctx context.Context, id string) (history.Projection, error) {
		l, m, err := a.r.App.Ledgers.Load(ctx, id)
		if err != nil {
			return history.Projection{}, err
		}
		return history.Projection{Manifest: m, Ledger: l, Snapshot: metrics.From(id, l.At, l.Devices())}, nil
	}
	return sqlite.ReadMetrics(ctx, a.r.database(), w, visit)
}

// Samples reads recorded identities and raw observations, including retired devices.
func (a ArchiveReader) Samples(ctx context.Context, m metrics.Metric, from, to time.Time, f history.MetricFilter) ([]metrics.Series, error) {
	var result []metrics.Series
	w := sqlite.MetricWindow{Metric: m, Filter: f, From: from, To: to}
	err := a.metricWindow(ctx, w, func(h *sqlite.History) error {
		var err error
		result, err = h.Samples(ctx, m, from, to, f)
		return err
	})
	return result, err
}

// Daily reads retained UTC-day aggregates, including rollover after raw data expires.
func (a ArchiveReader) Daily(ctx context.Context, m metrics.Metric, from, to time.Time, f history.MetricFilter) ([]history.DailyMetric, error) {
	var result []history.DailyMetric
	w := sqlite.MetricWindow{Metric: m, Filter: f, From: from, To: to, Daily: true}
	err := a.metricWindow(ctx, w, func(h *sqlite.History) error {
		var err error
		result, err = h.Daily(ctx, m, from, to, f)
		return err
	})
	return result, err
}

// Rebuild older wired projections from the original publication. Inherited or
// incomplete observations do not establish a new attachment in a partial round.
func observedWindow(v *workflow.View, rows []locate.Sighting, cutoff time.Time) []locate.Sighting {
	if len(rows) == 0 {
		return rows
	}
	round := v.Manifest.Round()
	// Verify each reporting device once per address table. One switch often
	// supplies thousands of endpoint rows, including alternative placements.
	complete := func(dim evidence.Dimension) func(string) bool {
		checked := make(map[string]bool)
		return func(host string) bool {
			if ok, known := checked[host]; known {
				return ok
			}
			addr, err := netip.ParseAddr(host)
			d := v.Ledger.ByMgmt(addr)
			ok := err == nil && d != nil && round.Status(d, dim).Complete()
			checked[host] = ok
			return ok
		}
	}
	hasMAC, hasARP := complete(swtele.DimMAC), complete(swtele.DimARP)
	keep := func(s *locate.Sighting) bool {
		if s.ObservedAt.IsZero() || s.ObservedAt.Before(cutoff) {
			return false
		}
		if len(s.Associations) > 0 && (s.Level == "wireless_ap" || s.Level == "vpc") {
			return true
		}
		if s.Confidence == locate.Ambiguous && s.VPC == nil && slices.ContainsFunc(s.Bindings, func(b locate.Binding) bool { return hasARP(b.Mgmt) }) {
			return true
		}
		if s.Mgmt != "" {
			return hasMAC(s.Mgmt)
		}
		return len(s.Associations) > 0 || slices.ContainsFunc(s.Ports, func(p locate.Port) bool { return hasMAC(p.Mgmt) })
	}

	// A sighting carries all candidate ports, bindings and peer evidence.
	// Avoid copying the entire struct unless a filtered row left a gap.
	n := 0
	for i := range rows {
		if keep(&rows[i]) {
			if i != n {
				rows[n] = rows[i]
			}
			n++
		}
	}
	clear(rows[n:])
	return rows[:n]
}

// EndpointRecords reads the endpoint history knowable at this publication.
func (a ArchiveReader) EndpointRecords(ctx context.Context, through ledger.Manifest) ([]locate.Record, error) {
	return a.r.EndpointRecords(ctx, through.Batch, "", "")
}
