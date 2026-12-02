package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/gatework/netops/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
)

// BatchPoint names the latest publication with evidence at the cutoff.
type BatchPoint struct {
	ID     string
	At     time.Time
	Detail bool
	legacy bool
}

// Newer orders publications by time and then by their sequence-bearing batch ID.
func (p BatchPoint) Newer(old BatchPoint) bool {
	return old.ID == "" || p.At.After(old.At) || p.At.Equal(old.At) && p.ID > old.ID
}

// BatchAt includes expired metadata so that callers never substitute an older view.
func BatchAt(ctx context.Context, root string, cutoff time.Time) (BatchPoint, error) {
	var best BatchPoint
	err := Read(ctx, root, func(db *sql.DB) error {
		best = BatchPoint{}
		tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			return fmt.Errorf("sqlite: begin batch search: %w", err)
		}
		defer func() { _ = tx.Rollback() }()
		for _, table := range []string{"ledger_history", "hist_batch"} {
			exists, err := hasTable(ctx, tx, table)
			if err != nil {
				return err
			}
			if !exists {
				continue
			}
			q := "SELECT batch,at,1 FROM ledger_history"
			legacy := table == "hist_batch"
			if legacy {
				q = "SELECT batch,at,detail FROM hist_batch"
			}
			var args []any
			if !cutoff.IsZero() {
				q += " WHERE at<=?"
				args = append(args, cutoff.UnixNano())
			}
			var p BatchPoint
			var at int64
			err = tx.QueryRowContext(ctx, q+" ORDER BY at DESC,batch DESC LIMIT 1", args...).Scan(&p.ID, &at, &p.Detail)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return fmt.Errorf("sqlite: select historical batch: %w", err)
			}
			p.At, p.legacy = time.Unix(0, at).UTC(), legacy
			if p.Newer(best) || p.ID == best.ID && p.At.Equal(best.At) && legacy {
				best = p
			}
		}
		return nil
	})
	return best, err
}

// LoadBatch reconstructs a published batch, including tables separated from older SQLite device models.
func LoadBatch(ctx context.Context, root string, p BatchPoint) (*ledger.Ledger, ledger.Manifest, error) {
	return loadBatch(ctx, root, p, nil)
}

// LoadAddressBatch opens the normalized archive for a path query.
func LoadAddressBatch(ctx context.Context, root string, batch string, at time.Time, targets []string) (*ledger.Ledger, ledger.Manifest, error) {
	return loadBatch(ctx, root, BatchPoint{ID: batch, At: at, Detail: true, legacy: true}, targets)
}

func loadBatch(ctx context.Context, root string, p BatchPoint, targets []string) (*ledger.Ledger, ledger.Manifest, error) {
	var m ledger.Manifest
	var l *ledger.Ledger
	if !p.Detail {
		return nil, m, fmt.Errorf("%w: detailed history expired for %s", ledger.ErrNoBatch, p.ID)
	}
	err := Read(ctx, root, func(db *sql.DB) error {
		l, m = nil, ledger.Manifest{}
		tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			return fmt.Errorf("sqlite: open batch replay: %w", err)
		}
		defer func() { _ = tx.Rollback() }()
		m, err = archivedManifest(ctx, tx, p)
		if err != nil {
			return err
		}
		devs, err := replayModels(ctx, tx, p)
		if err != nil {
			return err
		}
		if len(devs) != len(m.Devices) {
			return errors.New("sqlite: incomplete archived member set")
		}
		for _, h := range m.Devices {
			if devs[h] == nil {
				return fmt.Errorf("sqlite: missing archived member %s", h)
			}
		}
		counts := map[string]map[string]int{}
		if err := restoreBatchAddresses(ctx, tx, p, devs, targets, counts); err != nil {
			return err
		}
		devices := make([]*swtele.Device, 0, len(devs))
		for _, h := range m.Devices {
			devices = append(devices, devs[h])
		}
		if len(targets) > 0 {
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
	q := "SELECT manifest,receipts FROM ledger_history WHERE batch=?"
	if p.legacy {
		q = "SELECT manifest,receipts FROM hist_batch WHERE detail=1 AND batch=?"
	}
	var b, rc []byte
	if err := tx.QueryRowContext(ctx, q, p.ID).Scan(&b, &rc); err != nil {
		return ledger.Manifest{}, fmt.Errorf("sqlite: read batch: %w", err)
	}
	var m ledger.Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return ledger.Manifest{}, fmt.Errorf("sqlite: decode archived manifest: %w", err)
	}
	if m.Batch != p.ID || !m.At.Equal(p.At) {
		return ledger.Manifest{}, errors.New("sqlite: archival manifest identity mismatch")
	}
	if len(rc) > 0 {
		if err := json.Unmarshal(rc, &m.Receipts); err != nil {
			return ledger.Manifest{}, fmt.Errorf("sqlite: decode archived receipts: %w", err)
		}
	}
	return m, nil
}

func replayModels(ctx context.Context, tx *sql.Tx, p BatchPoint) (map[string]*swtele.Device, error) {
	q := "SELECT m.host,d.digest,d.payload FROM ledger_member m JOIN ledger_model d USING(digest) WHERE batch=?"
	if p.legacy {
		q = "SELECT m.host,d.id,d.model FROM hist_member m JOIN hist_device d ON d.id=m.device WHERE batch=?"
	}
	rows, err := tx.QueryContext(ctx, q, p.ID)
	if err != nil {
		return nil, fmt.Errorf("sqlite: archived models: %w", err)
	}
	defer rows.Close()
	devs := map[string]*swtele.Device{}
	for rows.Next() {
		var host, digest string
		var b []byte
		if err := rows.Scan(&host, &digest, &b); err != nil {
			return nil, fmt.Errorf("sqlite: read model: %w", err)
		}
		if string(evidence.DigestOf(b)) != digest {
			return nil, errors.New("sqlite: archived model digest mismatch")
		}
		var d swtele.Device
		if err := json.Unmarshal(b, &d); err != nil {
			return nil, fmt.Errorf("sqlite: decode model: %w", err)
		}
		if host != d.Identity.Mgmt.String() {
			return nil, errors.New("sqlite: archived model identity mismatch")
		}
		devs[host] = &d
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: iterate archived models: %w", err)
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

// restoreBatchAddresses keeps unrelated endpoints out of an address-filtered view.
func restoreBatchAddresses(ctx context.Context, tx *sql.Tx, p BatchPoint, devs map[string]*swtele.Device, targets []string, counts map[string]map[string]int) error {
	if !p.legacy {
		return nil
	}
	if len(targets) == 0 {
		return restoreAddresses(ctx, tx, p.ID, devs)
	}
	var unknownHost bool
	add := func(e workflow.AddressEvidence) {
		d := devs[e.Mgmt]
		if d == nil {
			unknownHost = true
			return
		}
		if e.ARP != nil {
			d.L3.ARP = append(d.L3.ARP, *e.ARP)
		} else {
			d.L2.MACs = append(d.L2.MACs, *e.FDB)
		}
	}
	if err := targetedAddresses(ctx, tx, p.ID, targets, add, counts); err != nil {
		return err
	}
	if unknownHost {
		return errors.New("sqlite: address belongs to missing batch member")
	}
	return nil
}
