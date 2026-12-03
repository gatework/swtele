// Package sqlite persists structured observation history in a shared SQLite database.
package sqlite

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/netops/assess"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/metrics"
)

//go:embed history_archive.sql
var schema string

const historySchemaVersion = 5

// History shares the caller's database and does not close it.
type History struct{ db *sql.DB }

// NewHistory creates or verifies the schema in one transaction.
func NewHistory(ctx context.Context, db *sql.DB) (*History, error) {
	h := &History{db: db}
	var initialized bool
	err := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='history_schema' AND type='table')").Scan(&initialized)
	if err != nil {
		return nil, storageError("check history schema", err)
	}
	if initialized {
		v, err := schemaVersion(ctx, db)
		if err != nil {
			return nil, err
		}
		if v == historySchemaVersion {
			return h, h.ensureHistoryViews(ctx)
		}
	}
	err = h.transaction(ctx, false, func(tx *sql.Tx) error {
		return InstallArchiveSchema(ctx, tx)
	})
	if err != nil {
		return nil, err
	}
	return h, h.ensureHistoryViews(ctx)
}

func schemaVersion(ctx context.Context, q interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}) (int, error) {
	var lo, hi int
	if err := q.QueryRowContext(ctx, "SELECT min(version),max(version) FROM history_schema").Scan(&lo, &hi); err != nil {
		return 0, storageError("read history schema version", err)
	}
	if lo != hi || lo < 1 || hi > historySchemaVersion {
		return 0, fmt.Errorf("unsupported history schema range %d-%d", lo, hi)
	}
	return lo, nil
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
func (h *History) Put(ctx context.Context, p workflow.ArchiveBatch) error {
	return h.transaction(ctx, false, func(tx *sql.Tx) error {
		m := p.View.Manifest
		body, err := json.Marshal(m)
		if err != nil {
			return storageError("create batch", err)
		}
		receipts, err := json.Marshal(m.Receipts)
		if err != nil {
			return storageError("create batch", err)
		}
		res, err := tx.ExecContext(ctx, "INSERT INTO hist_batch VALUES(?,?,1,?,?) ON CONFLICT(batch) DO NOTHING", m.Batch, m.At.UnixNano(), body, receipts)
		if err != nil {
			return storageError("create batch", err)
		}
		n, err := res.RowsAffected()
		if err != nil || n == 0 {
			return storageError("create batch", err)
		}
		if err := recordAssetRows(ctx, tx, m, p.View.Ledger.Devices()); err != nil {
			return err
		}
		inherited, err := inheritMembers(ctx, tx, m)
		if err != nil {
			return err
		}
		if len(inherited) > 0 {
			p.Snapshot.Devices = maps.Clone(p.Snapshot.Devices)
			maps.DeleteFunc(p.Snapshot.Devices, func(host string, _ metrics.Device) bool { return inherited[host] })
		}
		for _, d := range p.View.Ledger.Devices() {
			if inherited[d.Identity.Mgmt.String()] {
				continue
			}
			if err := writeDevice(ctx, tx, m.Batch, d, p.View.Ledger); err != nil {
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

func writeAnalysis(ctx context.Context, tx *sql.Tx, p workflow.ArchiveBatch) error {
	m := p.View.Manifest
	for _, c := range p.Changes {
		row := workflow.ArchivedChange{Change: c}
		if d := p.View.Ledger.Device(c.Mgmt); d != nil {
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

// Bump this revision when the deterministic endpoint projection changes.
const endpointRevision = 5

const hasExternalSources = `coalesce(json_extract(CAST(b.manifest AS TEXT),'$.external_sha256'),'')<>''`

// The schema-1 writer already included external and ambiguous attachments at
// revision 3. The file-schema-3 writer used the same marker for wired-only rows.
const pendingEndpointProjection = `NOT EXISTS (SELECT 1 FROM hist_endpoint_revision e WHERE e.batch=b.batch
	AND (e.revision>=? OR (e.revision=4 AND NOT (` + hasExternalSources + `)) OR (e.revision=3 AND coalesce(json_extract(CAST(b.manifest AS TEXT),'$.schema'),0)<3)))`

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
		WHERE (SELECT (incoming.at,incoming.batch)<(owner.at,owner.batch)
			FROM hist_batch incoming, hist_batch owner
			WHERE incoming.batch=excluded.batch AND owner.batch=hist_endpoint.batch)`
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

func writeDevice(ctx context.Context, tx *sql.Tx, batch string, d *swtele.Device, l *ledger.Ledger) error {
	host := d.Identity.Mgmt.String()
	base := *d
	if base.System.ModelFrom == "neighbor" {
		base.System.Model, base.System.ModelFrom = "", ""
	}
	base.L2.MACs = nil
	base.L3.ARP = nil
	b, err := json.Marshal(&base)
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
	if inserted > 0 {
		if err := writeRouteIndex(ctx, tx, id, &base); err != nil {
			return err
		}
	}
	arp, err := writeTable(ctx, tx, d, swtele.DimARP, d.L3.ARP, l)
	if err != nil {
		return err
	}
	fdb, err := writeTable(ctx, tx, d, swtele.DimMAC, d.L2.MACs, l)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO hist_member VALUES(?,?,?,?,?,?)", batch, host, d.Name(), id, arp, fdb)
	return storageError("link batch device", err)
}

func writeTable(ctx context.Context, tx *sql.Tx, d *swtele.Device, dim evidence.Dimension, entries any, l *ledger.Ledger) (string, error) {
	host := d.Identity.Mgmt.String()
	at, coverage := d.CollectedAt(dim), d.Coverage.Status(dim)
	b, err := json.Marshal([]any{host, d.Identity.Normalize().ID, dim, at.UTC(), coverage, entries})
	if err != nil {
		return "", storageError("register address table", err)
	}
	id := string(evidence.DigestOf(b))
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
	return a.Unmap().String()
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
func (h *History) Batches(ctx context.Context, from, to time.Time) ([]workflow.HistoricalBatch, error) {
	lo, hi := bounds(from, to)
	return scanRows(ctx, h.db, func(r *sql.Rows) (workflow.HistoricalBatch, error) {
		var b workflow.HistoricalBatch
		var at int64
		err := r.Scan(&b.Batch, &at, &b.Detail)
		b.At = stamp(at)
		return b, storageError("decode batch metadata", err)
	}, "SELECT batch,at,detail FROM hist_batch WHERE at>=? AND at<? ORDER BY at,batch", lo, hi)
}

// Risks returns findings and skipped outcomes as originally projected.
func (h *History) Risks(ctx context.Context, from, to time.Time) ([]workflow.HistoricalRisk, error) {
	lo, hi := bounds(from, to)
	return scanRows(ctx, h.db, func(r *sql.Rows) (workflow.HistoricalRisk, error) {
		var x workflow.HistoricalRisk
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

// Changes reports the stored, coverage-qualified comparisons.
func (h *History) Changes(ctx context.Context, from, to time.Time) ([]workflow.HistoricalChange, error) {
	lo, hi := bounds(from, to)
	return scanRows(ctx, h.db, func(r *sql.Rows) (workflow.HistoricalChange, error) {
		var x workflow.HistoricalChange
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

// inheritMembers copies only references for unchanged devices. If the
// parent's detail has expired, the file ledger can seed the entire batch.
func inheritMembers(ctx context.Context, tx *sql.Tx, m ledger.Manifest) (map[string]bool, error) {
	if m.Parent == "" || m.Refreshed == nil {
		return map[string]bool{}, nil
	}
	var detail bool
	err := tx.QueryRowContext(ctx, "SELECT detail FROM hist_batch WHERE batch=?", m.Parent).Scan(&detail)
	if errors.Is(err, sql.ErrNoRows) || err == nil && !detail {
		return map[string]bool{}, nil
	}
	if err != nil {
		return nil, storageError("look up inherited batch", err)
	}
	fresh := map[string]bool{}
	for _, host := range m.Refreshed.Hosts {
		fresh[host] = true
	}
	inherited := slices.DeleteFunc(slices.Clone(m.Devices), func(h string) bool { return fresh[h] })
	hosts, err := json.Marshal(inherited)
	if err != nil {
		return nil, storageError("encode inherited membership", err)
	}
	r, err := tx.ExecContext(ctx, `INSERT INTO hist_member(batch,host,name,device,arp,fdb)
 SELECT ?,m.host,m.name,m.device,m.arp,m.fdb FROM json_each(?) j JOIN hist_member m ON m.host=j.value AND m.batch=?`, m.Batch, string(hosts), m.Parent)
	if err != nil {
		return nil, storageError("inherit version references", err)
	}
	n, err := r.RowsAffected()
	if err != nil {
		return nil, storageError("verify inherited membership", err)
	}
	if n != int64(len(inherited)) {
		return nil, errors.New("sqlite: inherited device missing from indexed parent")
	}
	unchanged := make(map[string]bool, len(inherited))
	for _, host := range inherited {
		unchanged[host] = true
	}
	return unchanged, nil
}

// InstallArchiveSchema initializes or upgrades history in the caller's transaction.
func InstallArchiveSchema(ctx context.Context, tx *sql.Tx) error {
	var initialized bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='table' AND name='history_schema')").Scan(&initialized); err != nil {
		return storageError("check history schema", err)
	}
	if initialized {
		v, err := schemaVersion(ctx, tx)
		if err != nil || v == historySchemaVersion {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE history_schema SET version=? WHERE version=?", historySchemaVersion, v); err != nil {
			return storageError("migrate history schema", err)
		}
	}
	if _, err := tx.ExecContext(ctx, schema); err != nil {
		return storageError("initialize history schema", err)
	}
	if initialized {
		return backfillRouteIndex(ctx, tx)
	}
	return nil
}
