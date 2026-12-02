package bootstrap

import (
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/sqlite"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/overlay"
	"github.com/gatework/swtele/topology"
)

// ArchiveReader resolves legacy indexed evidence, current SQLite publications and retained file batches.
type ArchiveReader struct{ r *Resources }

// Archive opens access to the environment’s published evidence.
func (r *Resources) Archive() ArchiveReader { return ArchiveReader{r} }

type archivePoint struct {
	sqlite.BatchPoint
	file, indexed bool
}

// Batches lists publications in a half-open time range.
func (a ArchiveReader) Batches(ctx context.Context, from, to time.Time) ([]workflow.HistoricalBatch, error) {
	points, err := a.points(ctx)
	if err != nil {
		return nil, err
	}
	rows := []workflow.HistoricalBatch{}
	for _, p := range points {
		if !from.IsZero() && p.At.Before(from) || !to.IsZero() && !p.At.Before(to) {
			continue
		}
		rows = append(rows, workflow.HistoricalBatch{Batch: p.ID, At: p.At, Detail: p.Detail})
	}
	return rows, nil
}

func archiveRead[T any](ctx context.Context, root string, query func(*sqlite.History) (T, error)) (T, error) {
	var value T
	err := sqlite.ReadHistory(ctx, root, func(h *sqlite.History) error { v, err := query(h); value = v; return err })
	return value, err
}

// AddressView replays the verified projection for this file manifest. An
// unindexed or expired projection lets the caller read the exact file batch.
func (r *Resources) AddressView(ctx context.Context, m ledger.Manifest, targets []string) (*workflow.View, error) {
	b, err := archiveRead(ctx, r.Data, func(h *sqlite.History) (workflow.HistoricalBatch, error) {
		row, _, err := h.SelectBatch(ctx, m.Batch, time.Time{})
		return row, err
	})
	if err != nil {
		return nil, err
	}
	if !b.Detail {
		return nil, ledger.ErrNoBatch
	}
	l, stored, err := sqlite.LoadAddressBatch(ctx, r.Data, b.Batch, b.At, targets)
	if err != nil {
		return nil, err
	}
	// Receipts are encoded separately by both stores.
	file, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	indexed, err := json.Marshal(stored)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(file, indexed) {
		return nil, errors.New("历史索引与所选台账不一致")
	}
	return &workflow.View{Ledger: l, Manifest: stored, Graph: topology.Build(l)}, nil
}

// SelectBatch selects an explicit publication or the latest one at a cutoff.
func (a ArchiveReader) SelectBatch(ctx context.Context, batch string, at time.Time) (workflow.HistoricalBatch, bool, error) {
	rows, err := a.Batches(ctx, time.Time{}, time.Time{})
	if err != nil {
		return workflow.HistoricalBatch{}, false, err
	}
	for _, row := range slices.Backward(rows) {
		if (batch == "" || row.Batch == batch) && (at.IsZero() || !row.At.After(at)) {
			return row, true, nil
		}
	}
	return workflow.HistoricalBatch{}, false, nil
}

// Lookup reads ARP and FDB evidence for an address in one publication.
func (a ArchiveReader) Lookup(ctx context.Context, id string, ip netip.Addr, mac swtele.MAC) ([]workflow.AddressEvidence, error) {
	return a.address(ctx, id, "", "", ip, mac)
}

// DeviceEntries reads one reporting device’s archived address table.
func (a ArchiveReader) DeviceEntries(ctx context.Context, id, device string, dim evidence.Dimension) ([]workflow.AddressEvidence, error) {
	return a.address(ctx, id, device, dim, netip.Addr{}, swtele.MAC{})
}

// DeviceTable preserves observation status even when filtering produces no rows.
func (a ArchiveReader) DeviceTable(ctx context.Context, id, owner string, dim evidence.Dimension, ip netip.Addr, mac swtele.MAC) (workflow.TableEvidence, []workflow.AddressEvidence, error) {
	var meta workflow.TableEvidence
	points, err := a.points(ctx)
	if err != nil {
		return meta, nil, err
	}
	for _, p := range points {
		if p.ID != id {
			continue
		}
		if p.indexed {
			rows, err := archiveRead(ctx, a.r.Data, func(h *sqlite.History) ([]workflow.AddressEvidence, error) {
				var rows []workflow.AddressEvidence
				var err error
				meta, rows, err = h.DeviceTable(ctx, id, owner, dim, ip, mac)
				return rows, err
			})
			return meta, rows, err
		}
		v, err := a.view(ctx, p)
		if err != nil {
			return meta, nil, err
		}
		d, err := reporter(v.Ledger, owner)
		if err != nil {
			return meta, nil, err
		}
		meta = workflow.TableEvidence{Name: d.Name(), DeviceID: d.Identity.Normalize().ID, Mgmt: d.Identity.Mgmt.String(), Batch: id, ObservedAt: d.CollectedAt(dim), Coverage: d.Coverage.Status(dim)}
		row := workflow.AddressEvidence{Name: meta.Name, DeviceID: meta.DeviceID, Mgmt: meta.Mgmt, Batch: id}
		return meta, appendModelAddresses([]workflow.AddressEvidence{}, d, row, dim, ip, mac, resolvedMACs(v.Ledger, ip)), nil
	}
	return meta, nil, ledger.ErrNoBatch
}

func reporter(l *ledger.Ledger, owner string) (*swtele.Device, error) {
	if addr, err := netip.ParseAddr(owner); err == nil {
		if d := l.ByMgmt(addr); d != nil {
			return d, nil
		}
	}
	var matches []*swtele.Device
	for _, d := range l.Devices() {
		if d.Identity.Normalize().ID == owner {
			matches = append(matches, d)
		}
	}
	if len(matches) == 0 {
		for _, d := range l.Devices() {
			if strings.EqualFold(owner, d.Name()) {
				matches = append(matches, d)
			}
		}
	}
	switch len(matches) {
	case 0:
		return nil, fmt.Errorf("%w: %s", workflow.ErrNoDevice, owner)
	case 1:
		return matches[0], nil
	default:
		return nil, fmt.Errorf("设备名称 %q 在批次 %s 中不唯一，请用管理地址", owner, l.Batch)
	}
}

// Risks returns the recorded assessments without running current rules.
func (a ArchiveReader) Risks(ctx context.Context, from, to time.Time) ([]workflow.HistoricalRisk, error) {
	return archiveRead(ctx, a.r.Data, func(h *sqlite.History) ([]workflow.HistoricalRisk, error) { return h.Risks(ctx, from, to) })
}

// Changes returns the differences saved at publication or backfill.
func (a ArchiveReader) Changes(ctx context.Context, from, to time.Time) ([]workflow.HistoricalChange, error) {
	return archiveRead(ctx, a.r.Data, func(h *sqlite.History) ([]workflow.HistoricalChange, error) { return h.Changes(ctx, from, to) })
}

// Counts counts retained archive rows by class.
func (a ArchiveReader) Counts(ctx context.Context) (workflow.PruneResult, error) {
	return archiveRead(ctx, a.r.Data, func(h *sqlite.History) (workflow.PruneResult, error) { return h.Counts(ctx) })
}

// RequireAnalysis distinguishes missing projections from a successfully archived empty result.
func (a ArchiveReader) RequireAnalysis(ctx context.Context, batch string, from, to time.Time) error {
	points, err := a.points(ctx)
	if err != nil {
		return err
	}
	for _, p := range points {
		if !p.indexed && (batch == "" || p.ID == batch) && (from.IsZero() || !p.At.Before(from)) && (to.IsZero() || p.At.Before(to)) {
			return fmt.Errorf("批次 %s 尚未归档，请运行 swtele ledger backfill", p.ID)
		}
	}
	return nil
}

func (a ArchiveReader) points(ctx context.Context) ([]archivePoint, error) {
	points, err := sqlite.BatchPoints(ctx, a.r.Data)
	if err != nil {
		return nil, err
	}
	indexed, err := archiveRead(ctx, a.r.Data, func(h *sqlite.History) ([]workflow.HistoricalBatch, error) {
		return h.Batches(ctx, time.Time{}, time.Time{})
	})
	if err != nil {
		return nil, err
	}
	projected := map[string]bool{}
	for _, p := range indexed {
		projected[p.Batch] = true
	}
	files, err := a.r.App.Ledgers.Batches()
	if err != nil {
		return nil, err
	}
	inFiles := map[string]bool{}
	for _, id := range files {
		inFiles[id] = true
		if _, ok := points[id]; ok {
			continue
		}
		m, err := a.r.App.Ledgers.Manifest(ctx, id)
		if err != nil {
			return nil, err
		}
		points[id] = sqlite.BatchPoint{ID: id, At: m.At, Detail: true}
	}
	out := make([]archivePoint, 0, len(points))
	for id, p := range points {
		out = append(out, archivePoint{p, inFiles[id], projected[id]})
	}
	slices.SortFunc(out, func(a, b archivePoint) int { return cmp.Or(a.At.Compare(b.At), cmp.Compare(a.ID, b.ID)) })
	return out, nil
}

func (a ArchiveReader) view(ctx context.Context, p archivePoint) (*workflow.View, error) {
	if !p.Detail {
		return nil, fmt.Errorf("%w: batch detail expired: %s", ledger.ErrNoBatch, p.ID)
	}
	if p.file {
		v, err := a.r.App.Open(ctx, p.ID, false)
		if !errors.Is(err, ledger.ErrNoBatch) {
			return v, err
		}
	}
	l, m, err := sqlite.LoadBatch(ctx, a.r.Data, p.BatchPoint)
	if err != nil {
		return nil, err
	}
	return &workflow.View{Ledger: l, Manifest: m, Graph: topology.Build(l)}, nil
}

func (a ArchiveReader) address(ctx context.Context, id, owner string, dim evidence.Dimension, ip netip.Addr, hw swtele.MAC) ([]workflow.AddressEvidence, error) {
	points, err := a.points(ctx)
	if err != nil {
		return nil, err
	}
	for _, p := range points {
		if p.ID != id {
			continue
		}
		if p.indexed {
			return archiveRead(ctx, a.r.Data, func(h *sqlite.History) ([]workflow.AddressEvidence, error) {
				if owner != "" {
					return h.DeviceEntries(ctx, id, owner, dim)
				}
				return h.Lookup(ctx, id, ip, hw)
			})
		}
		v, err := a.view(ctx, p)
		if err != nil {
			return nil, err
		}
		return modelAddresses(v.Ledger, owner, dim, ip, hw)
	}
	return nil, ledger.ErrNoBatch
}

// withPublications clears the destination before each read, including a retry without the table.
func withPublications[T any](ctx context.Context, db *sql.DB, out *T, query func() error) error {
	var empty T
	*out = empty
	var exists bool
	if err := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='observation_publications' AND type='table')").Scan(&exists); err != nil {
		return fmt.Errorf("bootstrap: check external observations: %w", err)
	}
	if !exists {
		return nil
	}
	return query()
}

// ExternalPublicationCount counts retained external observations.
func (r *Resources) ExternalPublicationCount(ctx context.Context) (int64, error) {
	var n int64
	err := sqlite.Read(ctx, r.Data, func(db *sql.DB) error {
		return withPublications(ctx, db, &n, func() error { return db.QueryRowContext(ctx, "SELECT count(*) FROM observation_publications").Scan(&n) })
	})
	return n, err
}

// HasFabric tests for fabric observations bound to the exact batch.
func (r *Resources) HasFabric(ctx context.Context, batch string) (bool, error) {
	var ok bool
	err := r.readObservationID(ctx, batch, func(db *sql.DB) error {
		if err := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM observation_publications WHERE batch=? AND kind='fabric')", batch).Scan(&ok); err != nil {
			return fmt.Errorf("bootstrap: check batch fabric sources: %w", err)
		}
		return nil
	}, func(snaps []overlay.Snapshot) error {
		ok = slices.ContainsFunc(snaps, func(s overlay.Snapshot) bool { return s.Kind == overlay.Fabric })
		return nil
	})
	return ok, err
}

// EVPNBindings reads filtered fabric evidence from a fixed publication.
func (r *Resources) EVPNBindings(ctx context.Context, batch string, sc overlay.Scope, ip netip.Addr, mac swtele.MAC) ([]overlay.Binding, error) {
	var out []overlay.Binding
	err := r.readObservationID(ctx, batch, func(db *sql.DB) error {
		var err error
		out, err = readEVPNBindings(ctx, db, batch, sc, ip, mac)
		return err
	}, func(snaps []overlay.Snapshot) error {
		out = frozenEVPNBindings(snaps, sc, ip, mac)
		return nil
	})
	return out, err
}

// frozenEVPNBindings matches the indexed query's source order, raw producer
// rows and routing-domain filters. The decoded sidecar belongs to this read.
func frozenEVPNBindings(snaps []overlay.Snapshot, sc overlay.Scope, ip netip.Addr, mac swtele.MAC) []overlay.Binding {
	slices.SortFunc(snaps, func(a, b overlay.Snapshot) int { return cmp.Compare(a.Origin, b.Origin) })
	ip = ip.Unmap()
	macText := mac.String()
	out := []overlay.Binding{}
	for _, s := range snaps {
		if s.Kind != overlay.Fabric || sc.Origin != "" && sc.Origin != s.Origin {
			continue
		}
		for _, b := range s.Bindings {
			if sc.VRF != "" && sc.VRF != b.VRF || sc.VNI != 0 && sc.VNI != b.VNI || sc.VLAN != 0 && sc.VLAN != b.VLAN {
				continue
			}
			if ip.IsValid() && ip != b.IP.Unmap() || !mac.IsZero() && b.MAC != macText {
				continue
			}
			out = append(out, b)
		}
	}
	return out
}

// readEVPNBindings returns every recorded producer row in the selected fabric and
// routing domain. An IP or MAC lookup starts from that address's index.
func readEVPNBindings(ctx context.Context, db *sql.DB, batch string, sc overlay.Scope, ip netip.Addr, mac swtele.MAC) ([]overlay.Binding, error) {
	source := "observation_facts f"
	where := ""
	args := []any{batch, sc.Origin, sc.Origin, sc.VRF, sc.VRF, sc.VNI, sc.VNI, sc.VLAN, sc.VLAN}
	if ip.IsValid() {
		source += " INDEXED BY observations_binding_ip"
		where += " AND f.ip=?"
		args = append(args, ip.Unmap().String())
	} else if !mac.IsZero() {
		source += " INDEXED BY observations_binding_mac"
	}
	if !mac.IsZero() {
		where += " AND f.mac=?"
		args = append(args, mac.String())
	}
	query := `SELECT f.fact FROM observation_publications p CROSS JOIN ` + source + `
		WHERE p.batch=? AND p.kind='fabric' AND f.snapshot_id=p.snapshot_id AND f.family='binding'
		AND (?='' OR p.origin=?) AND (?='' OR f.vrf=?) AND (?=0 OR f.vni=?) AND (?=0 OR f.vlan=?)` + where + `
		ORDER BY p.origin,f.ordinal`
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("observations: select EVPN bindings: %w", err)
	}
	defer rows.Close()
	out := []overlay.Binding{}
	for rows.Next() {
		var b []byte
		if err := rows.Scan(&b); err != nil {
			return nil, fmt.Errorf("observations: read EVPN binding: %w", err)
		}
		var r overlay.Binding
		if err := json.Unmarshal(b, &r); err != nil {
			return nil, fmt.Errorf("observations: decode EVPN binding: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("observations: EVPN bindings: %w", err)
	}
	return out, nil
}

func resolvedMACs(l *ledger.Ledger, ip netip.Addr) map[swtele.MAC]bool {
	resolved := map[swtele.MAC]bool{}
	if ip.IsValid() {
		for _, ref := range l.ARP(ip.Unmap()) {
			if !ref.Entry.Incomplete && !ref.Entry.MAC.IsZero() {
				resolved[ref.Entry.MAC] = true
			}
		}
	}
	return resolved
}
func modelAddresses(l *ledger.Ledger, owner string, dim evidence.Dimension, ip netip.Addr, hw swtele.MAC) ([]workflow.AddressEvidence, error) {
	// Resolve an IP to FDB evidence using complete ARP entries from this publication.
	resolved := resolvedMACs(l, ip)
	rows := []workflow.AddressEvidence{}
	matched := 0
	for _, d := range l.Devices() {
		h := d.Identity.Mgmt.String()
		ident := d.Identity.Normalize().ID
		if owner != "" && owner != h && owner != ident && !strings.EqualFold(owner, d.Name()) {
			continue
		}
		matched++
		rows = appendModelAddresses(rows, d, workflow.AddressEvidence{Name: d.Name(), DeviceID: ident, Mgmt: h, Batch: l.Batch}, dim, ip, hw, resolved)
	}
	if owner != "" && matched > 1 {
		return nil, fmt.Errorf("sqlite: ambiguous historical device %q", owner)
	}
	if owner != "" && matched == 0 {
		return nil, fmt.Errorf("%w: %s", workflow.ErrNoDevice, owner)
	}
	return rows, nil
}
func appendModelAddresses(rows []workflow.AddressEvidence, d *swtele.Device, r workflow.AddressEvidence, dim evidence.Dimension, ip netip.Addr, hw swtele.MAC, resolved map[swtele.MAC]bool) []workflow.AddressEvidence {
	if dim == "" || dim == swtele.DimARP {
		r.ObservedAt = d.CollectedAt(swtele.DimARP)
		r.Coverage = d.Coverage.Status(swtele.DimARP)
		for _, e := range d.L3.ARP {
			if ip.IsValid() && e.IP.Unmap() != ip.Unmap() || !hw.IsZero() && e.MAC != hw {
				continue
			}
			r.ARP = &e
			rows = append(rows, r)
		}
		r.ARP = nil
	}
	if dim == "" || dim == swtele.DimMAC {
		r.ObservedAt = d.CollectedAt(swtele.DimMAC)
		r.Coverage = d.Coverage.Status(swtele.DimMAC)
		for _, e := range d.L2.MACs {
			if ip.IsValid() && !resolved[e.MAC] || !hw.IsZero() && e.MAC != hw {
				continue
			}
			r.FDB = &e
			rows = append(rows, r)
		}
	}
	return rows
}
