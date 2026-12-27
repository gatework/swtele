package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/history"
	"github.com/gatework/swtele/ledger"
)

// Lookup returns every matching ARP record and forwarding entry of a batch.
// An IP query follows each resolved IP-to-MAC binding, including conflicts.
func (h *History) Lookup(ctx context.Context, batch string, ip netip.Addr, mac swtele.MAC) ([]history.AddressEvidence, error) {
	if !ip.IsValid() && mac.IsZero() {
		return nil, errors.New("sqlite: an IP or MAC is required")
	}
	out := []history.AddressEvidence{}
	err := h.transaction(ctx, true, func(tx *sql.Tx) error {
		if err := checkDetailed(ctx, tx, batch); err != nil {
			return err
		}
		return visitAddresses(ctx, tx, batch, ip, mac, func(x history.AddressEvidence) { out = append(out, x) })
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func checkDetailed(ctx context.Context, tx *sql.Tx, batch string) error {
	var detail bool
	err := tx.QueryRowContext(ctx, "SELECT detail FROM hist_batch WHERE batch=?", batch).Scan(&detail)
	if errors.Is(err, sql.ErrNoRows) || err == nil && !detail {
		return fmt.Errorf("%w: %s", ledger.ErrNoBatch, batch)
	}
	return storageError("check detailed retention", err)
}

// DeviceEntries returns one reporting device's complete table in its original order.
func (h *History) DeviceEntries(ctx context.Context, batch, device string, dim evidence.Dimension) ([]history.AddressEvidence, error) {
	_, rows, err := h.DeviceTable(ctx, batch, device, dim, netip.Addr{}, swtele.MAC{})
	return rows, err
}

// DeviceTable resolves the reporter before filtering its rows. Coverage remains
// available for an empty result, including when the device rejected the command.
func (h *History) DeviceTable(ctx context.Context, batch, device string, dim evidence.Dimension, ip netip.Addr, mac swtele.MAC) (history.TableEvidence, []history.AddressEvidence, error) {
	meta := history.TableEvidence{Batch: batch}
	var table string
	switch dim {
	case swtele.DimARP:
		table = "arp"
	case swtele.DimMAC:
		table = "fdb"
	default:
		return meta, nil, fmt.Errorf("sqlite: unsupported address dimension %q", dim)
	}
	device = strings.TrimSpace(device)
	if a, err := netip.ParseAddr(device); err == nil {
		device = a.Unmap().String()
	}
	out := []history.AddressEvidence{}
	err := h.transaction(ctx, true, func(tx *sql.Tx) error {
		if err := checkDetailed(ctx, tx, batch); err != nil {
			return err
		}
		const resolve = `WITH candidates AS (
    SELECT m.host,m.name,t.id,coalesce(t.device_id,nullif(json_extract(CAST(d.model AS TEXT),'$.identity.id'),''),m.host) device_id,
    t.sampled,t.coverage,t.host AS reporter,t.dimension
    FROM hist_member m JOIN hist_device d ON d.id=m.device LEFT JOIN hist_table t ON t.id=m.%s
    WHERE m.batch=?1 AND (m.%s IS NULL OR t.id IS NOT NULL)
   ), matches AS (SELECT *,CASE WHEN host=?2 THEN 1 WHEN device_id=?2 THEN 2 ELSE 3 END AS priority
    FROM candidates WHERE host=?2 OR device_id=?2 OR name=?2 COLLATE NOCASE)
    SELECT coalesce(id,''),host,name,device_id,sampled,coalesce(coverage,''),coalesce(reporter,''),coalesce(dimension,''),count(*) OVER ()
     FROM matches WHERE priority=(SELECT min(priority) FROM matches) LIMIT 1`
		var n int
		var source, reporter string
		var dimension evidence.Dimension
		var at sql.NullInt64
		err := tx.QueryRowContext(ctx, fmt.Sprintf(resolve, table, table), batch, device).Scan(&source, &meta.Mgmt, &meta.Name, &meta.DeviceID, &at, &meta.Coverage, &reporter, &dimension, &n)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: %s", ledger.ErrNoDevice, device)
		}
		if err != nil {
			return storageError("find historical device", err)
		}
		if n > 1 {
			return fmt.Errorf("设备名称 %q 在批次 %s 中不唯一，请用管理地址", device, batch)
		}
		if source == "" {
			meta.Coverage = evidence.StatusNotRequested
			return nil
		}
		if reporter != meta.Mgmt || dimension != dim {
			return fmt.Errorf("%w: address table for %s in %s", ErrBatchConflict, meta.Mgmt, batch)
		}
		if at.Valid {
			meta.ObservedAt = stamp(at.Int64)
		}
		query, args := deviceAddressQuery(table, batch, source, dim, ip, mac)
		if err := readAddresses(ctx, tx, query+" ORDER BY a.ordinal", args, batch, func(x history.AddressEvidence) { out = append(out, x) }, nil); err != nil {
			return err
		}
		if ip.IsValid() || !mac.IsZero() {
			return nil
		}
		return verifyAddressTable(ctx, tx, meta, dim, source, out)
	})
	if err != nil {
		return history.TableEvidence{}, nil, err
	}
	return meta, out, nil
}

func deviceAddressQuery(table, batch, source string, dim evidence.Dimension, ip netip.Addr, mac swtele.MAC) (string, []any) {
	query := fmt.Sprintf(allAddresses, table) + " AND a.source=?"
	args := []any{batch, source}
	if ip.IsValid() {
		if dim == swtele.DimARP {
			query += " AND a.ip IN (?,?)"
		} else {
			// The IP may be resolved by a different device's ARP table.
			query += ` AND a.mac IN (SELECT binding.mac FROM hist_member reporter
      JOIN hist_address binding ON binding.source=reporter.arp
      WHERE reporter.batch=? AND binding.ip IN (?,?) AND binding.incomplete=0 AND binding.mac<>'')`
			args = append(args, batch)
		}
		key := ip.Unmap().String()
		args = append(args, key, mappedIP(key))
	}
	if !mac.IsZero() {
		query += " AND a.mac=?"
		args = append(args, mac.String())
	}
	return query, args
}

// A complete table must match the recorded source, even when no rows remain.
// Only this reporter's identity is needed. A filtered seek cannot make this
// check and must not expand into a full table scan.
func verifyAddressTable(ctx context.Context, tx *sql.Tx, meta history.TableEvidence, dim evidence.Dimension, source string, rows []history.AddressEvidence) error {
	const q = `SELECT d.id,d.model FROM hist_member m JOIN hist_device d ON d.id=m.device
		WHERE m.batch=? AND m.host=?`
	var digest evidence.Digest
	var body []byte
	if err := tx.QueryRowContext(ctx, q, meta.Batch, meta.Mgmt).Scan(&digest, &body); err != nil {
		return storageError("read address reporter", err)
	}
	var reporter struct {
		Identity device.Device `json:"identity"`
	}
	if evidence.DigestOf(body) != digest || json.Unmarshal(body, &reporter) != nil ||
		reporter.Identity.Mgmt.String() != meta.Mgmt || reporter.Identity.Normalize().ID != meta.DeviceID {
		return fmt.Errorf("%w: address reporter %s in %s", ErrBatchConflict, meta.Mgmt, meta.Batch)
	}
	var entries []any
	if len(rows) > 0 {
		entries = make([]any, len(rows))
		for i, row := range rows {
			if dim == swtele.DimARP {
				entries[i] = row.ARP
			} else {
				entries[i] = row.FDB
			}
		}
	}
	got, err := addressDigest(swtele.ObservationKey(reporter.Identity), dim, meta.ObservedAt, meta.Coverage, entries)
	if err != nil {
		return err
	}
	if got != source {
		return fmt.Errorf("%w: %s table for %s in %s", ErrBatchConflict, dim, meta.Mgmt, meta.Batch)
	}
	return nil
}

// Preserve malformed hits for readAddress to reject. Filtering them out would
// make a damaged table look like a successful search with no matches.
const addressFields = `SELECT m.host,t.device_id,m.name,t.sampled,t.coverage,
    CASE WHEN t.host=m.host AND m.arp<>m.fdb AND
        ((t.id=m.arp AND t.dimension='arp') OR (t.id=m.fdb AND t.dimension='mac'))
        THEN t.dimension ELSE '' END,a.ip,a.mac,a.port,a.vlan,a.vrf,a.kind,a.remote,a.incomplete,a.age,0 `
const allAddresses = addressFields + ` FROM hist_member m JOIN hist_table t ON t.id=m.%s JOIN hist_address a ON a.source=t.id WHERE m.batch=?`

// Select one version per reporting host, then seek to the composite
// (address,source) key. This also bounds searches for frequently seen MACs
// which can recur in thousands of historical versions.
const addressByIP = addressFields + ` FROM hist_member m CROSS JOIN hist_address a INDEXED BY hist_lookup_ip ON a.source=m.arp AND a.ip IN (?,?)
 CROSS JOIN hist_table t ON t.id=a.source WHERE m.batch=? ORDER BY m.host,a.ordinal`
const addressByMAC = addressFields + ` FROM json_each(?) needle CROSS JOIN hist_member m
 CROSS JOIN hist_address a INDEXED BY hist_lookup_mac ON a.source=m.%s AND a.mac=needle.value
 CROSS JOIN hist_table t ON t.id=a.source WHERE m.batch=? ORDER BY m.host,a.ordinal`

func visitAddresses(ctx context.Context, tx *sql.Tx, batch string, ip netip.Addr, mac swtele.MAC, visit func(history.AddressEvidence)) error {
	tables := []string{"arp", "fdb"}
	var macs []string
	switch {
	case ip.IsValid():
		matched := func(x history.AddressEvidence) {
			visit(x)
			if !x.ARP.Incomplete && !x.ARP.MAC.IsZero() {
				macs = append(macs, x.ARP.MAC.String())
			}
		}
		key := ip.Unmap().String()
		if err := readAddresses(ctx, tx, addressByIP, []any{key, mappedIP(key), batch}, batch, matched, nil); err != nil {
			return err
		}
		if len(macs) == 0 {
			return nil
		}
		slices.Sort(macs)
		macs = slices.Compact(macs)
		tables = []string{"fdb"}
	case !mac.IsZero():
		macs = []string{mac.String()}
	default:
		for _, table := range tables {
			if err := readAddresses(ctx, tx, fmt.Sprintf(allAddresses, table)+" ORDER BY m.host,a.ordinal", []any{batch}, batch, visit, nil); err != nil {
				return err
			}
		}
		return nil
	}
	needles, err := json.Marshal(macs)
	if err != nil {
		return storageError("encode resolved MACs", err)
	}
	for _, table := range tables {
		if err := readAddresses(ctx, tx, fmt.Sprintf(addressByMAC, table), []any{string(needles), batch}, batch, visit, nil); err != nil {
			return err
		}
	}
	return nil
}

func readAddresses(ctx context.Context, tx *sql.Tx, query string, args []any, batch string, visit func(history.AddressEvidence), counts map[string]map[string]int) error {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("sqlite: select addresses: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var n int
		x, err := readAddress(rows, &n)
		if err != nil {
			return err
		}
		if n > 0 && counts != nil && x.FDB != nil {
			if counts[x.Mgmt] == nil {
				counts[x.Mgmt] = map[string]int{}
			}
			counts[x.Mgmt][swtele.InterfaceKey(x.FDB.Port)] = n
		}
		x.Batch = batch
		visit(x)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("sqlite: read addresses: %w", err)
	}
	return nil
}

func readAddress(r *sql.Rows, cardinality *int) (history.AddressEvidence, error) {
	var x history.AddressEvidence
	var at, age sql.NullInt64
	var ip, vrf, remote sql.NullString
	var incomplete sql.NullBool
	var dim, rawMAC, port, kind string
	var vlan int
	if err := r.Scan(&x.Mgmt, &x.DeviceID, &x.Name, &at, &x.Coverage, &dim, &ip, &rawMAC, &port, &vlan, &vrf, &kind, &remote, &incomplete, &age, cardinality); err != nil {
		return x, fmt.Errorf("sqlite: address row: %w", err)
	}
	if at.Valid {
		x.ObservedAt = stamp(at.Int64)
	}
	var mac swtele.MAC
	if rawMAC != "" {
		var err error
		mac, err = swtele.ParseMAC(rawMAC)
		if err != nil {
			return x, fmt.Errorf("sqlite: MAC: %w", err)
		}
	}
	if dim == string(swtele.DimARP) {
		a := swtele.ARPEntry{MAC: mac, VLAN: vlan, Interface: port, Kind: kind, VRF: vrf.String, Incomplete: incomplete.Bool}
		if ip.Valid {
			var err error
			a.IP, err = netip.ParseAddr(ip.String)
			if err != nil {
				return x, fmt.Errorf("sqlite: ARP: %w", err)
			}
		}
		if age.Valid {
			a.Age = swtele.Some(time.Duration(age.Int64))
		}
		x.ARP = &a
	} else if dim == string(swtele.DimMAC) {
		e := swtele.MACEntry{MAC: mac, VLAN: vlan, Port: port, Kind: swtele.MACKind(kind)}
		if remote.Valid {
			var err error
			e.Remote, err = netip.ParseAddr(remote.String)
			if err != nil {
				return x, fmt.Errorf("sqlite: remote: %w", err)
			}
		}
		x.FDB = &e
	} else {
		return x, fmt.Errorf("%w: invalid address table for %s", ErrBatchConflict, x.Mgmt)
	}
	return x, nil
}

// writeFDB inserts consecutive rows together while preserving their original ordinals.
// Bound the SQL parameters and scratch space independently of the device table size.
func writeFDB(ctx context.Context, tx *sql.Tx, id string, d *swtele.Device, l *ledger.Ledger) error {
	const batchSize = 96
	const tuple = "(?,?,NULL,?,?,?,NULL,?,?,NULL,NULL,?)"
	counts := map[string]int{}
	args := make([]any, 0, batchSize*8)
	ordinal := 0
	for chunk := range slices.Chunk(d.L2.MACs, batchSize) {
		args = args[:0]
		for _, e := range chunk {
			key := swtele.InterfaceKey(e.Port)
			if _, ok := counts[key]; !ok && e.OnPort() {
				counts[key] = l.PortMACs(d, e.Port)
			}
			args = append(args, id, ordinal, e.MAC.String(), e.Port, e.VLAN, e.Kind, addr(e.Remote), key)
			ordinal++
		}
		//nolint:gosec // Only fixed placeholder tuples form the statement; row values are bound below.
		query := "INSERT INTO hist_address VALUES " + strings.Repeat(tuple+",", len(chunk)-1) + tuple
		if _, err := tx.ExecContext(ctx, query, args...); err != nil {
			return storageError("insert MAC entries", err)
		}
	}
	for key, n := range counts {
		if _, err := tx.ExecContext(ctx, "INSERT INTO hist_port VALUES(?,?,?)", id, key, n); err != nil {
			return storageError("insert port cardinality", err)
		}
	}
	return nil
}
