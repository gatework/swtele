// Package sqlite persists structured observation history in a shared SQLite database.
package sqlite

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/netip"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/history"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
)

//go:embed history_archive.sql
var schema string

const historySchemaVersion = 8

// History shares the caller's database and does not close it.
type History struct {
	db            *sql.DB
	legacyMetrics bool
	legacyClears  bool
	legacyWindows bool
}

// NewHistory installs the initial schema, leaving incompatible databases untouched.
func NewHistory(ctx context.Context, db *sql.DB) (*History, error) {
	h := &History{db: db}
	if err := h.transaction(ctx, false, func(tx *sql.Tx) error {
		return InstallArchiveSchema(ctx, tx)
	}); err != nil {
		return nil, err
	}
	return h, h.ensureHistoryViews(ctx)
}

type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Old histories lack the device generation and immutable batch digest. Neither
// can be recovered reliably after detail expiry, so require an explicit rebuild.
func checkHistorySchema(ctx context.Context, q rowQuerier) (bool, error) {
	var versioned, batches, legacy bool
	err := q.QueryRowContext(ctx, `SELECT
		EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='history_schema'),
		EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='hist_batch'),
		EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='ledger_history')`).Scan(&versioned, &batches, &legacy)
	if err != nil {
		return false, storageError("check history schema", err)
	}
	if legacy || versioned != batches {
		return false, fmt.Errorf("sqlite: unversioned or incomplete history: %w", ledger.ErrRebuildRequired)
	}
	if !versioned {
		return false, nil
	}
	var n, version int
	if err := q.QueryRowContext(ctx, "SELECT count(*),coalesce(min(version),0) FROM history_schema").Scan(&n, &version); err != nil {
		return false, storageError("read history schema version", err)
	}
	if n != 1 || version != historySchemaVersion && version != 7 {
		return true, fmt.Errorf("sqlite: history schema %d, require %d: %w", version, historySchemaVersion, ledger.ErrRebuildRequired)
	}
	return true, nil
}

// Has reports whether a published batch has already been projected, including
// batches whose detailed replay window has since expired.
func (h *History) Has(ctx context.Context, batch string) (bool, error) {
	var ok bool
	err := h.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM hist_batch WHERE batch=?)", batch).Scan(&ok)
	if err != nil {
		return false, fmt.Errorf("sqlite: check batch: %w", err)
	}
	return ok, nil
}

// Put indexes one batch atomically. Replaying an indexed batch has no effect.
func (h *History) Put(ctx context.Context, p history.Projection) error {
	return h.PutWithHolds(ctx, p, nil, nil)
}

// PutWithHolds commits a verified projection and the transition from pending
// acquisition ownership to ledger ownership in the same SQLite transaction.
func (h *History) PutWithHolds(ctx context.Context, p history.Projection, acquire, release []environment.Hold) error {
	m, err := verifiedManifest(ctx, p.Manifest, p.Ledger)
	if err != nil {
		return err
	}
	p.Manifest = m
	return h.transaction(ctx, false, func(tx *sql.Tx) error {
		created, err := createPublication(ctx, tx, m)
		if err != nil || !created {
			return err
		}
		if err := environment.ExchangeHoldsIn(ctx, tx, acquire, release); err != nil {
			return err
		}
		// Version 7 has mandatory address foreign keys. Preserve that writer
		// contract in place without rebuilding or dropping any historical table.
		var version int
		if err := tx.QueryRowContext(ctx, "SELECT version FROM history_schema").Scan(&version); err != nil {
			return storageError("read history version", err)
		}
		if err := recordAssetRows(ctx, tx, m, p.Ledger.Devices()); err != nil {
			return err
		}
		inherited, err := inheritMembers(ctx, tx, m, p.Ledger)
		if err != nil {
			return err
		}
		for _, d := range p.Ledger.Devices() {
			if inherited[d.Identity.Mgmt.String()] {
				continue
			}
			if err := writeDevice(ctx, tx, m.Batch, d, p.Ledger, version >= 8); err != nil {
				return err
			}
		}
		if err := writeMetrics(ctx, tx, p); err != nil {
			return err
		}
		return writeAnalysis(ctx, tx, p)
	})
}

type riskAssessment struct {
	assess.Assessment
	DeviceID string `json:"device_id,omitempty"`
}

func writeAnalysis(ctx context.Context, tx *sql.Tx, p history.Projection) error {
	m := p.Manifest
	for _, g := range p.Gaps {
		if _, err := tx.ExecContext(ctx, "INSERT INTO hist_gap VALUES(?,?,?,?,?,?,?,?,?)", m.Batch, p.Previous, m.At.UnixNano(), g.Mgmt, g.Batch, g.Dimension, g.Kind, g.Reason, g.Key); err != nil {
			return storageError("insert comparison gap", err)
		}
	}
	for _, c := range p.Changes {
		row := history.ArchivedChange{Change: c}
		if d := p.Ledger.Device(c.Mgmt); d != nil {
			row.DeviceID = d.Identity.Normalize().ID
		}
		b, err := json.Marshal(row)
		if err != nil {
			return storageError("insert change", err)
		}
		if _, err = tx.ExecContext(ctx, "INSERT INTO hist_change VALUES(?,?,?,?,?,?)", m.Batch, p.Previous, m.At.UnixNano(), c.Mgmt, c.Kind, b); err != nil {
			return storageError("insert change", err)
		}
	}
	for _, r := range p.Risks {
		b, err := json.Marshal(riskAssessment{Assessment: r.Assessment, DeviceID: r.DeviceID})
		if err != nil {
			return storageError("insert rule assessment", err)
		}
		coverage, err := json.Marshal(r.Coverage)
		if err != nil {
			return storageError("encode assessed coverage", err)
		}
		if _, err = tx.ExecContext(ctx, "INSERT INTO hist_risk VALUES(?,?,?,?,?,?,?,?)", m.Batch, m.At.UnixNano(), r.Mgmt, p.Policy, p.PolicySource, r.Scope, coverage, b); err != nil {
			return storageError("insert rule assessment", err)
		}
	}
	return writeEndpoints(ctx, tx, m.Batch, p.Sightings)
}

const hasExternalSources = `coalesce(json_extract(CAST(b.manifest AS TEXT),'$.external_sha256'),'')<>''`

const endpointRevision = locate.EndpointRevision

// Selection changed for wired observations too. Every earlier projection
// with retained detail needs replay, even without external sources.
const pendingEndpointProjection = `NOT EXISTS (SELECT 1 FROM hist_endpoint_revision e WHERE e.batch=b.batch AND e.revision>=?)`

// PendingEndpoints lists repairable publications in sampling order.
func (h *History) PendingEndpoints(ctx context.Context) ([]string, error) {
	return scanRows(ctx, h.db, func(rows *sql.Rows) (string, error) {
		var batch string
		err := rows.Scan(&batch)
		return batch, storageError("read pending endpoint index", err)
	}, "SELECT b.batch FROM hist_batch b WHERE b.detail=1 AND "+pendingEndpointProjection+" ORDER BY b.at,b.batch", endpointRevision)
}

// RepairEndpoints atomically replaces an obsolete projection for a retained batch.
func (h *History) RepairEndpoints(ctx context.Context, batch string, rows []locate.Sighting) error {
	return h.transaction(ctx, false, func(tx *sql.Tx) error {
		var pending bool
		err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM hist_batch b WHERE b.batch=? AND b.detail=1 AND "+pendingEndpointProjection+")", batch, endpointRevision).Scan(&pending)
		if err != nil || !pending {
			return storageError("check endpoint revision", err)
		}
		// Replace all rows when the original external sources can be replayed.
		// A wired-only repair must retain previously frozen external correlations.
		if _, err := tx.ExecContext(ctx, `DELETE FROM hist_endpoint WHERE batch=?
    AND (EXISTS (SELECT 1 FROM hist_batch b WHERE b.batch=hist_endpoint.batch AND `+hasExternalSources+`)
       OR (coalesce(json_array_length(payload,'$.associations'),0)=0
           AND coalesce(json_extract(payload,'$.level'),'') NOT IN ('wireless_ap','vpc')))`, batch); err != nil {
			return storageError("clear obsolete endpoints", err)
		}
		return writeEndpoints(ctx, tx, batch, rows)
	})
}

func writeEndpoints(ctx context.Context, tx *sql.Tx, batch string, rows []locate.Sighting) error {
	// A repair can establish that a sample was already known before its
	// current owner. Historical cutoffs must see it from that publication.
	const insert = `INSERT INTO hist_endpoint VALUES(?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT DO UPDATE SET batch=excluded.batch, payload=excluded.payload
		WHERE excluded.batch < hist_endpoint.batch`
	for _, s := range rows {
		s.IP = s.IP.Unmap()
		b, err := json.Marshal(s)
		if err != nil {
			return storageError("insert endpoint", err)
		}
		if _, err = tx.ExecContext(ctx, insert, s.IP.String(), s.MAC.String(), s.Site, s.VRF, s.VLAN, s.ObservedAt.UnixNano(), s.Mgmt, s.DeviceID, s.Port, batch, b); err != nil {
			return storageError("insert endpoint", err)
		}
	}
	_, err := tx.ExecContext(ctx, "INSERT INTO hist_endpoint_revision VALUES(?,?) ON CONFLICT(batch) DO UPDATE SET revision=excluded.revision", batch, endpointRevision)
	return storageError("mark endpoint revision", err)
}

func archiveModel(d *swtele.Device) (swtele.Device, []byte, error) {
	base := *d
	base.L2.MACs = nil
	base.L3.ARP = nil
	b, err := ledger.MarshalDevice(&base)
	return base, b, err
}

func writeDevice(ctx context.Context, tx *sql.Tx, batch string, d *swtele.Device, l *ledger.Ledger, sparse bool) error {
	host := d.Identity.Mgmt.String()
	base, b, err := archiveModel(d)
	if err != nil {
		return storageError("insert device facts", err)
	}
	id := string(evidence.DigestOf(b))
	res, err := tx.ExecContext(ctx, "INSERT INTO hist_device VALUES(?,?) ON CONFLICT DO NOTHING", id, b)
	if err != nil {
		return storageError("insert device facts", err)
	}
	inserted, err := res.RowsAffected()
	if err != nil {
		return storageError("register device model", err)
	}
	if inserted > 0 && (!sparse || hasRoutingContext(d)) {
		if err := writeRouteIndex(ctx, tx, id, &base); err != nil {
			return err
		}
	}
	table := func(dim evidence.Dimension) (sql.NullString, error) {
		if sparse && omittedTable(d, dim) {
			return sql.NullString{}, nil
		}
		ref, err := writeTable(ctx, tx, d, dim, l)
		return sql.NullString{String: ref, Valid: err == nil}, err
	}
	arp, err := table(swtele.DimARP)
	if err != nil {
		return err
	}
	fdb, err := table(swtele.DimMAC)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO hist_member VALUES(?,?,?,?,?,?)", batch, host, d.Name(), id, arp, fdb)
	return storageError("link batch device", err)
}

func tableDigest(d *swtele.Device, dim evidence.Dimension) (string, error) {
	// MarshalDevice omits both nil and empty address slices. They therefore
	// need the same reference after a file round trip.
	var entries any
	if dim == swtele.DimARP && len(d.L3.ARP) > 0 {
		entries = d.L3.ARP
	}
	if dim == swtele.DimMAC && len(d.L2.MACs) > 0 {
		entries = d.L2.MACs
	}
	return addressDigest(swtele.ObservationKey(d.Identity), dim, d.CollectedAt(dim), d.Coverage.Status(dim), entries)
}

func addressDigest(key string, dim evidence.Dimension, at time.Time, coverage evidence.Status, entries any) (string, error) {
	b, err := json.Marshal([]any{key, dim, at.UTC(), coverage, entries})
	if err != nil {
		return "", storageError("encode address table", err)
	}
	return string(evidence.DigestOf(b)), nil
}

func writeTable(ctx context.Context, tx *sql.Tx, d *swtele.Device, dim evidence.Dimension, l *ledger.Ledger) (string, error) {
	host := d.Identity.Mgmt.String()
	at, coverage := d.CollectedAt(dim), d.Coverage.Status(dim)
	id, err := tableDigest(d, dim)
	if err != nil {
		return "", err
	}
	res, err := tx.ExecContext(ctx, "INSERT INTO hist_table VALUES(?,?,?,?,?,?) ON CONFLICT DO NOTHING", id, host, d.Identity.Normalize().ID, dim, nanos(at), coverage)
	if err != nil {
		return "", storageError("register address table", err)
	}
	n, err := res.RowsAffected()
	if err != nil || n == 0 {
		return id, storageError("register address table", err)
	}
	if dim == swtele.DimMAC {
		if err := writeFDB(ctx, tx, id, d, l); err != nil {
			return "", err
		}
		return id, nil
	}
	stmt, err := tx.PrepareContext(ctx, "INSERT INTO hist_address VALUES(?,?,?,?,?,?,?,?,?,?,?,?)")
	if err != nil {
		return "", storageError("register address table", err)
	}
	defer stmt.Close()
	for i, e := range d.L3.ARP {
		var age any
		if e.Age.OK {
			age = int64(e.Age.V)
		}
		if _, err := stmt.ExecContext(ctx, id, i, addr(e.IP), e.MAC.String(), e.Interface, e.VLAN, e.VRF, e.Kind, nil, e.Incomplete, age, swtele.InterfaceKey(e.Interface)); err != nil {
			return "", storageError("insert ARP entry", err)
		}
	}
	return id, nil
}

func addr(a netip.Addr) any {
	if !a.IsValid() {
		return nil
	}
	// The device digest includes the original IPv4-mapped spelling. Search
	// both spellings at lookup time instead of changing the stored model.
	return a.String()
}
func nanos(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.UnixNano()
}
func stamp(n int64) time.Time { return time.Unix(0, n).UTC() }

func bounds(from, to time.Time) (int64, int64) {
	lo, hi := int64(-1<<63), int64(1<<63-1)
	if !from.IsZero() {
		lo = from.UnixNano()
	}
	if !to.IsZero() {
		hi = to.UnixNano()
	}
	return lo, hi
}

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func scanRows[T any](ctx context.Context, q querier, scan func(*sql.Rows) (T, error), query string, args ...any) ([]T, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("sqlite: query history: %w", err)
	}
	defer rows.Close()
	out := []T{}
	for rows.Next() {
		v, err := scan(rows)
		if err != nil {
			return nil, fmt.Errorf("sqlite: read history: %w", err)
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: iterate history: %w", err)
	}
	return out, nil
}

// Batches lists indexed publications in ascending time order.
func (h *History) Batches(ctx context.Context, from, to time.Time) ([]history.Batch, error) {
	lo, hi := bounds(from, to)
	return scanRows(ctx, h.db, func(r *sql.Rows) (history.Batch, error) {
		var b history.Batch
		var at int64
		err := r.Scan(&b.Batch, &at, &b.Detail)
		b.At = stamp(at)
		return b, storageError("decode batch metadata", err)
	}, "SELECT batch,at,detail FROM hist_batch WHERE at>=? AND at<? ORDER BY at,batch", lo, hi)
}

// Risks returns findings and skipped outcomes as originally projected.
func (h *History) Risks(ctx context.Context, from, to time.Time) ([]history.Risk, error) {
	lo, hi := bounds(from, to)
	return scanRows(ctx, h.db, func(r *sql.Rows) (history.Risk, error) {
		var x history.Risk
		var b []byte
		var at int64
		var coverage []byte
		if err := r.Scan(&x.Batch, &at, &x.Mgmt, &x.Policy, &x.PolicySource, &x.Scope, &coverage, &b); err != nil {
			return x, storageError("decode risk assessment", err)
		}
		x.At = stamp(at)
		if err := json.Unmarshal(coverage, &x.Coverage); err != nil {
			return x, storageError("decode assessed coverage", err)
		}
		var saved riskAssessment
		err := json.Unmarshal(b, &saved)
		x.Assessment, x.DeviceID = saved.Assessment, saved.DeviceID
		return x, storageError("decode risk assessment", err)
	}, "SELECT batch,at,host,policy,policy_source,scope,coverage,assessment FROM hist_risk WHERE at>=? AND at<? ORDER BY at,batch,host", lo, hi)
}

// Gaps returns non-comparable observations separately from verified changes.
func (h *History) Gaps(ctx context.Context, from, to time.Time) ([]history.ComparisonGap, error) {
	lo, hi := bounds(from, to)
	return scanRows(ctx, h.db, func(r *sql.Rows) (history.ComparisonGap, error) {
		var x history.ComparisonGap
		var at int64
		g := &x.Gap
		err := r.Scan(&x.Batch, &x.Previous, &at, &g.Mgmt, &g.Batch, &g.Dimension, &g.Kind, &g.Reason, &g.Key)
		x.At = stamp(at)
		return x, storageError("decode comparison gap", err)
	}, "SELECT batch,previous,at,host,side,dimension,kind,reason,object_key FROM hist_gap WHERE at>=? AND at<? ORDER BY at,batch,host,kind,rowid", lo, hi)
}

// Changes reports the stored, coverage-qualified comparisons.
func (h *History) Changes(ctx context.Context, from, to time.Time) ([]history.Change, error) {
	lo, hi := bounds(from, to)
	return scanRows(ctx, h.db, func(r *sql.Rows) (history.Change, error) {
		var x history.Change
		var b []byte
		var at int64
		if err := r.Scan(&x.Batch, &x.Previous, &at, &b); err != nil {
			return x, storageError("decode change record", err)
		}
		x.At = stamp(at)
		err := json.Unmarshal(b, &x.ArchivedChange)
		return x, storageError("decode change record", err)
	}, "SELECT batch,previous,at,payload FROM hist_change WHERE at>=? AND at<? ORDER BY at,batch,host,kind,rowid", lo, hi)
}

func (h *History) transaction(ctx context.Context, readOnly bool, fn func(*sql.Tx) error) error {
	tx, err := h.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: readOnly})
	if err != nil {
		return fmt.Errorf("sqlite: begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx); err != nil {
		return fmt.Errorf("sqlite: history: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("sqlite: commit: %w", err)
	}
	return nil
}

func storageError(operation string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("sqlite: %s: %w", operation, err)
}

// InstallArchiveSchema initializes history in the caller's transaction.
func InstallArchiveSchema(ctx context.Context, tx *sql.Tx) error {
	installed, err := checkHistorySchema(ctx, tx)
	if err != nil {
		return err
	}
	if !installed {
		if _, err := tx.ExecContext(ctx, schema); err != nil {
			return storageError("initialize history schema", err)
		}
	}
	// This additive index starts with new observations. Older summaries
	// cannot prove which missing fields were actually requested.
	_, err = tx.ExecContext(ctx, metricClockSchema)
	return storageError("initialize metric clocks", err)
}

// A missing projection means a probe was never requested. An observed empty
// table is still a version with an identity, a coverage status and a clock.
func omittedTable(d *swtele.Device, dim evidence.Dimension) bool {
	if d.Coverage.Status(dim) != evidence.StatusNotRequested || !d.CollectedAt(dim).IsZero() {
		return false
	}
	if dim == swtele.DimARP {
		return len(d.L3.ARP) == 0
	}
	return len(d.L2.MACs) == 0
}

func hasRoutingContext(d *swtele.Device) bool {
	if len(d.L3.Forwarding) > 0 || len(d.L3.Lookups) > 0 || len(d.L3.ARP) > 0 || len(d.L2.MACs) > 0 {
		return true
	}
	for _, dim := range []evidence.Dimension{swtele.DimForwarding, swtele.DimRouteLookups, swtele.DimNeighbors, swtele.DimInterfaces, swtele.DimAddresses, swtele.DimARP, swtele.DimMAC} {
		if d.Coverage.Status(dim) != evidence.StatusNotRequested {
			return true
		}
	}
	return false
}
