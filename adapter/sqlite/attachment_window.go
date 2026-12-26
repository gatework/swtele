package sqlite

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
)

// WindowAttachments serves published observations directly. For older indexes it
// reconstructs the queried observations from retained models without backfilling.
func (h *History) WindowAttachments(ctx context.Context, ip, mac string, from, to time.Time, replay func(BatchPoint) ([]locate.Sighting, error)) ([]locate.Sighting, error) {
	return h.WindowAttachmentsWithFiles(ctx, ip, mac, from, to, replay, nil)
}

// WindowAttachmentsWithFiles merges retained file sightings with the indexed window.
func (h *History) WindowAttachmentsWithFiles(ctx context.Context, ip, mac string, from, to time.Time, replay func(BatchPoint) ([]locate.Sighting, error), files []PublishedSighting) ([]locate.Sighting, error) {
	pending, err := h.pendingAttachmentPoints(ctx)
	if err != nil {
		return nil, err
	}
	if len(pending) == 0 && len(files) == 0 {
		return h.attachments(ctx, ip, mac, from, to)
	}
	if len(pending) > 0 && replay == nil {
		return nil, errors.New("sqlite: pending endpoint observations require replay")
	}
	lo, hi := bounds(from, to)
	stored, err := scanRows(ctx, h.db, func(row *sql.Rows) (PublishedSighting, error) {
		var s PublishedSighting
		var body []byte
		var published int64
		err := row.Scan(&s.Batch, &published, &body)
		s.Published = stamp(published)
		if err == nil {
			err = json.Unmarshal(body, &s.Sighting)
			s.Sighting.IP = s.Sighting.IP.Unmap()
		}
		return s, storageError("decode window attachment", err)
	}, `SELECT e.batch,b.at,e.payload FROM hist_endpoint e JOIN hist_batch b ON b.batch=e.batch WHERE e.sampled>=? AND e.sampled<? AND (?='' OR e.ip IN (?,?)) AND (?='' OR e.mac=?)`, lo, hi, ip, ip, mappedIP(ip), mac, mac)
	if err != nil {
		return nil, err
	}
	repairing := map[string]BatchPoint{}
	for _, p := range pending {
		repairing[p.ID] = p
	}
	selected := func(s locate.Sighting) bool {
		at := s.ObservedAt.UnixNano()
		return at >= lo && at < hi && (ip == "" || s.IP.String() == ip) && (mac == "" || s.MAC.String() == mac)
	}
	result, err := h.pendingSightings(ctx, files, selected)
	if err != nil {
		return nil, err
	}
	for _, row := range stored {
		// The persistent repair also preserves frozen cross-domain evidence.
		if p, pending := repairing[row.Batch]; !pending || p.keepFrozenAttachment(row.Sighting) {
			result = append(result, row)
		}
	}
	for _, p := range pending {
		obs, err := replay(p)
		if err != nil {
			return nil, err
		}
		for _, s := range obs {
			s.IP = s.IP.Unmap()
			if selected(s) {
				result = append(result, PublishedSighting{Sighting: s, Batch: p.ID, Published: p.At})
			}
		}
	}
	return OrderedAttachments(result), nil
}

// A file list can predate a concurrent backfill or prune. Once a checkpoint
// exists the indexed rows (including their absence after expiry) take priority.
func (h *History) pendingSightings(ctx context.Context, files []PublishedSighting, selected func(locate.Sighting) bool) ([]PublishedSighting, error) {
	var ids []string
	for _, r := range files {
		if len(ids) == 0 || ids[len(ids)-1] != r.Batch {
			ids = append(ids, r.Batch)
		}
	}
	indexed, err := h.indexedBatches(ctx, ids)
	if err != nil {
		return nil, err
	}
	var pending []PublishedSighting
	for _, r := range files {
		r.Sighting.IP = r.Sighting.IP.Unmap()
		if !indexed[r.Batch] && selected(r.Sighting) {
			pending = append(pending, r)
		}
	}
	return pending, nil
}

// Older publications without their external sources can still carry frozen attachments.
func (p BatchPoint) keepFrozenAttachment(s locate.Sighting) bool {
	return !p.frozenSources && (len(s.Associations) > 0 || s.Level == "wireless_ap" || s.Level == "vpc")
}

// OrderedAttachments deduplicates by the SQLite observation key. When publications share an observation,
// the earliest publication owns it. A frozen row wins a tie with its repair.
func OrderedAttachments(rows []PublishedSighting) []locate.Sighting {
	compareKey := func(a, b locate.Sighting) int {
		return cmp.Or(a.ObservedAt.Compare(b.ObservedAt), cmp.Compare(a.IP.String(), b.IP.String()), cmp.Compare(a.MAC.String(), b.MAC.String()), cmp.Compare(a.Mgmt, b.Mgmt), cmp.Compare(a.Port, b.Port), cmp.Compare(a.Site, b.Site), cmp.Compare(a.VRF, b.VRF), cmp.Compare(a.VLAN, b.VLAN), cmp.Compare(a.DeviceID, b.DeviceID))
	}
	slices.SortStableFunc(rows, func(a, b PublishedSighting) int {
		return cmp.Or(compareKey(a.Sighting, b.Sighting), cmp.Compare(a.Batch, b.Batch))
	})
	rows = slices.CompactFunc(rows, func(a, b PublishedSighting) bool { return compareKey(a.Sighting, b.Sighting) == 0 })
	out := make([]locate.Sighting, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.Sighting)
	}
	return out
}

func (h *History) pendingAttachmentPoints(ctx context.Context) ([]BatchPoint, error) {
	var indexed bool
	if err := h.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='hist_endpoint_revision' AND type='table')").Scan(&indexed); err != nil {
		return nil, storageError("read endpoint revision", err)
	}
	query := "SELECT b.batch,b.at," + hasExternalSources + " FROM hist_batch b WHERE b.detail=1"
	var args []any
	if indexed {
		args = append(args, endpointRevision)
		query += " AND " + pendingEndpointProjection
	}
	return scanRows(ctx, h.db, func(row *sql.Rows) (BatchPoint, error) {
		p := BatchPoint{Detail: true}
		var at int64
		err := row.Scan(&p.ID, &at, &p.frozenSources)
		p.At = stamp(at)
		return p, storageError("read pending endpoint batch", err)
	}, query+" ORDER BY b.at,b.batch", args...)
}

// RestoreAttachmentTimes restores clocks on the private replay of a pre-clock
// device model. The saved table timestamp confirms that the old writer used
// the device observation time. Modern partial acquisitions keep their own clocks.
func (h *History) RestoreAttachmentTimes(ctx context.Context, batch string, l *ledger.Ledger) error {
	rows, err := h.db.QueryContext(ctx, `SELECT m.host,a.sampled,f.sampled FROM hist_member m
        LEFT JOIN hist_table a ON a.id=m.arp LEFT JOIN hist_table f ON f.id=m.fdb WHERE m.batch=?`, batch)
	if err != nil {
		return storageError("load archived table clocks", err)
	}
	defer rows.Close()
	for rows.Next() {
		var host string
		var arp, fdb sql.NullInt64
		if err := rows.Scan(&host, &arp, &fdb); err != nil {
			return storageError("read archived table clocks", err)
		}
		d := l.Device(host)
		if d == nil || len(d.Collected) > 0 || len(d.Acquisition) > 0 {
			continue
		}
		at := d.Observed.UnixNano()
		if !d.Observed.IsZero() && (arp.Valid && arp.Int64 == at || fdb.Valid && fdb.Int64 == at) {
			for _, dim := range d.Coverage.Dimensions() {
				if dim != swtele.DimARP && dim != swtele.DimMAC && d.Coverage.Status(dim).Usable() {
					d.Collect(dim, d.Observed)
				}
			}
		}
		if arp.Valid {
			d.Collect(swtele.DimARP, stamp(arp.Int64))
		}
		if fdb.Valid {
			d.Collect(swtele.DimMAC, stamp(fdb.Int64))
		}
	}
	return storageError("iterate archived table clocks", rows.Err())
}

// PublishedSighting keeps an endpoint observation tied to the publication that recorded it.
type PublishedSighting struct {
	Batch     string
	Published time.Time
	Sighting  locate.Sighting
}

// SightingsThrough excludes observations from later publications, even when their samples are older.
func (h *History) SightingsThrough(ctx context.Context, through ledger.Manifest) ([]PublishedSighting, error) {
	return h.publishedSightings(ctx, BatchPoint{ID: through.Batch, At: through.At}, "", "")
}
