package bootstrap

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/observations"
	"github.com/gatework/swtele/adapter/sqlite"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/overlay"
)

// EndpointObservations joins wired evidence to the exact external publication.
func (r *Resources) EndpointObservations(ctx context.Context, v *workflow.View) ([]locate.Sighting, error) {
	var snaps []overlay.Snapshot
	err := r.ReadObservationBatch(ctx, v.Manifest, func(db *sql.DB) error {
		var err error
		snaps, err = observations.Batch(ctx, db, v.Manifest.Batch)
		return err
	}, func(frozen []overlay.Snapshot) error { snaps = frozen; return nil })
	if err != nil {
		return nil, err
	}
	opts := v.LocationOptions()
	return overlay.EndpointObservations(ctx, v.Ledger, v.Graph, opts, snaps)
}

func (r *Resources) archiveEndpointRows(ctx context.Context, v *workflow.View, ip, mac string, cutoff time.Time) ([]locate.Sighting, error) {
	var rows []locate.Sighting
	if v.Manifest.ExternalDigest != "" || len(v.Manifest.ExternalSources) > 0 {
		var err error
		rows, err = r.EndpointObservations(ctx, v)
		if err != nil {
			return nil, err
		}
	} else {
		addr, _ := netip.ParseAddr(ip)
		hw, _ := swtele.ParseMAC(mac)
		opts := v.LocationOptions()
		rows = locate.New(v.Ledger, v.Graph, opts).ObservationsFor(addr, hw)
	}
	return observedWindow(v, rows, cutoff), nil
}

// EndpointRecords uses the journal only when it covers the selected head.
// Historical reads and interrupted publications replay their retained evidence.
func (r *Resources) EndpointRecords(ctx context.Context, batch, ip, mac string) ([]locate.Record, error) {
	if batch == "" && r.App.History != nil {
		latest, err := r.App.Ledgers.Latest(ctx)
		if err != nil && !errors.Is(err, ledger.ErrNoBatch) {
			return nil, err
		}
		if latest != "" {
			batch = latest
			records, err := r.App.History.Records(ctx, batch, ip, mac)
			if err != nil || records != nil {
				return records, err
			}
		}
	}
	return r.Archive().recordsThrough(ctx, batch, ip, mac)
}

func (r *Resources) repairJournal(ctx context.Context) error {
	if r.App.History == nil {
		return nil
	}
	id, err := r.App.Ledgers.Latest(ctx)
	if errors.Is(err, ledger.ErrNoBatch) {
		return nil
	}
	if err != nil {
		return err
	}
	if records, err := r.App.History.Records(ctx, id, "", ""); err != nil || records != nil {
		return err
	}
	m, err := r.App.Ledgers.Manifest(ctx, id)
	if err != nil {
		return err
	}
	records, err := r.Archive().recordsThrough(ctx, id, "", "")
	if err != nil {
		return err
	}
	return r.App.History.Restore(ctx, m, records, r.App.Keep)
}

func (a ArchiveReader) recordsThrough(ctx context.Context, batch, ip, mac string) ([]locate.Record, error) {
	points, err := a.points(ctx)
	if err != nil {
		return nil, err
	}
	index := publicationIndex(points, batch, time.Time{})
	if index < 0 {
		if batch != "" {
			return nil, fmt.Errorf("%w: %s", ledger.ErrNoBatch, batch)
		}
		return []locate.Record{}, nil
	}
	chosen := points[index].BatchPoint
	var rows []sqlite.PublishedSighting
	replay := map[string]bool{}
	err = sqlite.ReadHistory(ctx, a.r.database(), func(h *sqlite.History) error {
		stored, pending, err := h.AttachmentRecordsThrough(ctx, chosen, ip, mac)
		if err != nil {
			return err
		}
		rows = stored
		clear(replay)
		for _, p := range pending {
			replay[p.ID] = true
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	// Publication order bounds what was knowable. The sample cutoff below
	// independently excludes observations dated after this publication.
	for _, p := range points[:index+1] {
		if !p.Detail || p.indexed && !replay[p.ID] {
			continue
		}
		obs, err := a.replayEndpoints(ctx, p, ip, mac, replay[p.ID])
		if err != nil {
			return nil, err
		}
		for _, s := range obs {
			if !s.ObservedAt.After(chosen.At) && matchesEndpoint(s, ip, mac) {
				rows = append(rows, sqlite.PublishedSighting{Batch: p.ID, Published: p.At, Sighting: s})
			}
		}
	}
	// Match the journal: age the endpoint by its last observation, not
	// the publication timestamp of a reused reading or today's wall clock.
	cutoff := chosen.At.UTC().AddDate(0, 0, -a.r.ArchiveRetention().EndpointDays)
	return slices.DeleteFunc(endpointHistory(rows), func(rec locate.Record) bool {
		return rec.Last.Before(cutoff)
	}), nil
}

func (a ArchiveReader) replayEndpoints(ctx context.Context, p archivePoint, ip, mac string, restoreClocks bool) ([]locate.Sighting, error) {
	v, err := a.view(ctx, p)
	if err != nil {
		return nil, err
	}
	if restoreClocks {
		err := sqlite.ReadHistory(ctx, a.r.database(), func(h *sqlite.History) error { return h.RestoreAttachmentTimes(ctx, p.ID, v.Ledger) })
		if err != nil {
			return nil, err
		}
	}
	return a.r.archiveEndpointRows(ctx, v, ip, mac, time.Time{})
}

func endpointHistory(rows []sqlite.PublishedSighting) []locate.Record {
	slices.SortStableFunc(rows, func(a, b sqlite.PublishedSighting) int {
		x, y := a.Sighting, b.Sighting
		return cmp.Or(x.ObservedAt.Compare(y.ObservedAt), cmp.Compare(a.Batch, b.Batch), x.IP.Compare(y.IP), cmp.Compare(x.MAC.String(), y.MAC.String()), cmp.Compare(x.Mgmt, y.Mgmt), cmp.Compare(x.Port, y.Port))
	})
	indices := map[locate.EndpointKey]int{}
	out := []locate.Record{}
	for _, row := range rows {
		s := row.Sighting
		s.IP = s.IP.Unmap()
		i, ok := indices[s.Key()]
		if !ok {
			i = len(out)
			indices[s.Key()] = i
			out = append(out, locate.Record{})
		}
		out[i].Observe(s, row.Batch)
	}
	return out
}

func matchesEndpoint(s locate.Sighting, ip, mac string) bool {
	return (ip == "" || ip == s.IP.Unmap().String()) && (mac == "" || mac == s.MAC.String())
}
