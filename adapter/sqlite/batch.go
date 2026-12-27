package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/netip"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
)

// BatchPoint names the latest publication with evidence at the cutoff.
type BatchPoint struct {
	ID            string
	At            time.Time
	Detail        bool
	Digest        evidence.Digest
	frozenSources bool
}

// Newer orders publications by time and then by their sequence-bearing batch ID.
func (p BatchPoint) Newer(old BatchPoint) bool {
	return old.ID == "" || p.At.After(old.At) || p.At.Equal(old.At) && p.ID > old.ID
}

// BatchAt includes expired metadata so that callers never substitute an older view.
func BatchAt(ctx context.Context, root string, cutoff time.Time) (BatchPoint, error) {
	var best BatchPoint
	err := ReadHistory(ctx, root, func(h *History) error {
		best = BatchPoint{}
		p, ok, err := h.SelectBatch(ctx, "", cutoff)
		if err == nil && ok {
			best = BatchPoint{ID: p.Batch, At: p.At, Detail: p.Detail}
		}
		return err
	})
	return best, err
}

// LoadBatch reconstructs a published batch, including tables separated from older SQLite device models.
func LoadBatch(ctx context.Context, root string, p BatchPoint) (*ledger.Ledger, ledger.Manifest, error) {
	return loadBatch(ctx, root, p, nil)
}

// LoadAddressBatch opens the normalized archive for a path query.
func LoadAddressBatch(ctx context.Context, root string, batch string, at time.Time, targets []string) (*ledger.Ledger, ledger.Manifest, error) {
	return loadBatch(ctx, root, BatchPoint{ID: batch, At: at, Detail: true}, targets)
}

func loadBatch(ctx context.Context, root string, p BatchPoint, targets []string) (*ledger.Ledger, ledger.Manifest, error) {
	var m ledger.Manifest
	var l *ledger.Ledger
	if !p.Detail {
		return nil, m, fmt.Errorf("%w: detailed history expired for %s", ledger.ErrNoBatch, p.ID)
	}
	err := ReadHistory(ctx, root, func(h *History) error {
		l, m = nil, ledger.Manifest{}
		tx, err := h.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			return fmt.Errorf("sqlite: open batch replay: %w", err)
		}
		defer func() { _ = tx.Rollback() }()
		m, err = archivedManifest(ctx, tx, p)
		if err != nil {
			return err
		}
		devices, counts, err := replayDevices(ctx, tx, m, targets)
		if err != nil {
			return err
		}
		if counts != nil {
			l = ledger.NewAddressView(m.Batch, m.At, devices, counts)
		} else {
			l = ledger.New(m.Batch, m.At, devices)
		}
		return nil
	})
	if err == nil && l == nil {
		err = ledger.ErrNoBatch
	}
	return l, m, err
}

func archivedManifest(ctx context.Context, tx *sql.Tx, p BatchPoint) (ledger.Manifest, error) {
	body, receipts, detail, err := publication(ctx, tx, p)
	if err != nil {
		return ledger.Manifest{}, err
	}
	if !detail {
		return ledger.Manifest{}, fmt.Errorf("%w: detailed history expired for %s", ledger.ErrNoBatch, p.ID)
	}
	return decodeArchivedManifest(p, body, receipts)
}

func decodeArchivedManifest(p BatchPoint, body, receipts []byte) (ledger.Manifest, error) {
	var m ledger.Manifest
	if err := json.Unmarshal(body, &m); err != nil {
		return ledger.Manifest{}, fmt.Errorf("sqlite: decode archived manifest: %w", err)
	}
	if m.Schema != swtele.Schema {
		return ledger.Manifest{}, fmt.Errorf("sqlite: batch %s schema %d: %w", p.ID, m.Schema, ledger.ErrRebuildRequired)
	}
	if m.Batch != p.ID || !m.At.Equal(p.At) {
		return ledger.Manifest{}, fmt.Errorf("%w: %s", ErrBatchConflict, p.ID)
	}
	if len(receipts) > 0 {
		if err := json.Unmarshal(receipts, &m.Receipts); err != nil {
			return ledger.Manifest{}, fmt.Errorf("sqlite: decode archived receipts: %w", err)
		}
	}
	return m, nil
}

// A target query deliberately restores only a subset of ARP and FDB rows.
// A nil cardinality index means a complete replay, including the fallback
// when a targeted query cannot establish port cardinalities.
func replayDevices(ctx context.Context, tx *sql.Tx, m ledger.Manifest, targets []string) ([]*swtele.Device, map[string]map[string]int, error) {
	devs, err := replayModels(ctx, tx, m)
	if err != nil {
		return nil, nil, err
	}
	counts, err := loadAddressTables(ctx, tx, m.Batch, devs, targets)
	if err != nil {
		return nil, nil, err
	}
	devices := make([]*swtele.Device, 0, len(devs))
	for _, host := range m.Devices {
		if err := ctx.Err(); err != nil {
			return nil, nil, storageError("verify replay", err)
		}
		d := devs[host]
		if counts == nil {
			b, err := ledger.MarshalDevice(d)
			if err != nil {
				return nil, nil, err
			}
			if evidence.DigestOf(b) != m.DeviceDigests[host] {
				return nil, nil, fmt.Errorf("%w: device %s in %s", ErrBatchConflict, host, m.Batch)
			}
		}
		devices = append(devices, d)
	}
	return devices, counts, nil
}

const memberSources = ` FROM hist_member m JOIN hist_device d ON d.id=m.device
	LEFT JOIN hist_table a ON a.id=m.arp AND a.host=m.host AND a.dimension=?
	LEFT JOIN hist_table f ON f.id=m.fdb AND f.host=m.host AND f.dimension=?
	WHERE m.batch=? AND (m.arp IS NULL OR a.id IS NOT NULL) AND (m.fdb IS NULL OR f.id IS NOT NULL)
	AND (a.id IS NULL OR f.id IS NULL OR f.device_id=a.device_id)`

type tableMetadata struct {
	sampled  sql.NullInt64
	coverage evidence.Status
}

func (t tableMetadata) matches(d *swtele.Device, dim evidence.Dimension) bool {
	if t.coverage == "" {
		return omittedTable(d, dim)
	}
	at := d.CollectedAt(dim)
	return t.coverage == d.Coverage.Status(dim) && t.sampled.Valid == !at.IsZero() &&
		(!t.sampled.Valid || t.sampled.Int64 == at.UnixNano())
}

func replayModels(ctx context.Context, tx *sql.Tx, m ledger.Manifest) (map[string]*swtele.Device, error) {
	const q = `SELECT m.host,m.name,d.id,d.model,coalesce(a.device_id,f.device_id),a.sampled,coalesce(a.coverage,''),f.sampled,coalesce(f.coverage,'')` + memberSources
	rows, err := tx.QueryContext(ctx, q, swtele.DimARP, swtele.DimMAC, m.Batch)
	if err != nil {
		return nil, fmt.Errorf("sqlite: archived models: %w", err)
	}
	defer rows.Close()
	devs := make(map[string]*swtele.Device, len(m.Devices))
	for rows.Next() {
		var host, name, digest string
		var id sql.NullString
		var arp, fdb tableMetadata
		var b []byte
		if err := rows.Scan(&host, &name, &digest, &b, &id, &arp.sampled, &arp.coverage, &fdb.sampled, &fdb.coverage); err != nil {
			return nil, fmt.Errorf("sqlite: read model: %w", err)
		}
		if string(evidence.DigestOf(b)) != digest {
			return nil, fmt.Errorf("%w: archived model digest for %s", ErrBatchConflict, host)
		}
		var d swtele.Device
		if err := json.Unmarshal(b, &d); err != nil {
			return nil, fmt.Errorf("sqlite: decode model: %w", err)
		}
		if host != d.Identity.Mgmt.String() || name != d.Name() || id.Valid && id.String != d.Identity.Normalize().ID ||
			!arp.matches(&d, swtele.DimARP) || !fdb.matches(&d, swtele.DimMAC) {
			return nil, fmt.Errorf("%w: archived member metadata for %s", ErrBatchConflict, host)
		}
		if err := verifyModel(m, &d); err != nil {
			return nil, err
		}
		devs[host] = &d
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: iterate archived models: %w", err)
	}
	if len(devs) != len(m.Devices) {
		return nil, fmt.Errorf("%w: incomplete members of %s", ErrBatchConflict, m.Batch)
	}
	for _, host := range m.Devices {
		if devs[host] == nil {
			return nil, fmt.Errorf("%w: missing member %s in %s", ErrBatchConflict, host, m.Batch)
		}
	}
	return devs, nil
}

func restoreAddresses(ctx context.Context, tx *sql.Tx, batch string, devs map[string]*swtele.Device) error {
	for _, dim := range []string{"arp", "fdb"} {
		q := "SELECT m.host,a.ip,a.mac,a.port,a.vlan,a.vrf,a.kind,a.remote,a.incomplete,a.age FROM hist_member m JOIN hist_address a ON a.source=m." + dim + " WHERE m.batch=? ORDER BY m.host,a.ordinal"
		if err := replayTable(ctx, tx, q, batch, dim, devs); err != nil {
			return err
		}
	}
	return nil
}

func replayTable(ctx context.Context, tx *sql.Tx, q, batch, dim string, devs map[string]*swtele.Device) error {
	rows, err := tx.QueryContext(ctx, q, batch)
	if err != nil {
		return fmt.Errorf("sqlite: archived %s table: %w", dim, err)
	}
	defer rows.Close()
	for rows.Next() {
		var h string
		var ip, mac, port, vrf, kind, remote sql.NullString
		var vlan, age sql.NullInt64
		var incomplete sql.NullBool
		if err := rows.Scan(&h, &ip, &mac, &port, &vlan, &vrf, &kind, &remote, &incomplete, &age); err != nil {
			return fmt.Errorf("sqlite: decode %s row: %w", dim, err)
		}
		d := devs[h]
		if d == nil {
			return fmt.Errorf("sqlite: unknown forwarding table owner %s", h)
		}
		var hw swtele.MAC
		if mac.String != "" {
			hw, err = swtele.ParseMAC(mac.String)
			if err != nil {
				return fmt.Errorf("sqlite: invalid MAC: %w", err)
			}
		}
		switch dim {
		case "arp":
			addr, err := storedIP(ip)
			if err != nil {
				return err
			}
			row := swtele.ARPEntry{IP: addr, MAC: hw, VLAN: int(vlan.Int64), Interface: port.String, Kind: kind.String, VRF: vrf.String, Incomplete: incomplete.Bool}
			if age.Valid {
				row.Age = swtele.Some(time.Duration(age.Int64))
			}
			d.L3.ARP = append(d.L3.ARP, row)
		case "fdb":
			addr, err := storedIP(remote)
			if err != nil {
				return err
			}
			d.L2.MACs = append(d.L2.MACs, swtele.MACEntry{MAC: hw, VLAN: int(vlan.Int64), Port: port.String, Kind: swtele.MACKind(kind.String), Remote: addr})
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("sqlite: archived %s rows: %w", dim, err)
	}
	return nil
}

func storedIP(value sql.NullString) (netip.Addr, error) {
	if !value.Valid {
		return netip.Addr{}, nil
	}
	ip, err := netip.ParseAddr(value.String)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("sqlite: invalid stored IP: %w", err)
	}
	return ip, nil
}
