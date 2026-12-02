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

	"github.com/gatework/netops/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
)

// Lookup returns every matching ARP record and forwarding entry of a batch.
// An IP query follows each resolved IP-to-MAC binding, including conflicts.
func (h *History) Lookup(ctx context.Context, batch string, ip netip.Addr, mac swtele.MAC) ([]workflow.AddressEvidence, error) {
	if !ip.IsValid() && mac.IsZero() {
		return nil, errors.New("sqlite: an IP or MAC is required")
	}
	out := []workflow.AddressEvidence{}
	err := h.transaction(ctx, true, func(tx *sql.Tx) error {
		if err := checkDetailed(ctx, tx, batch); err != nil {
			return err
		}
		return visitAddresses(ctx, tx, batch, ip, mac, func(x workflow.AddressEvidence) { out = append(out, x) })
	})
	return out, err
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
// A retained device with an empty table yields an empty slice.
func (h *History) DeviceEntries(ctx context.Context, batch, device string, dim evidence.Dimension) ([]workflow.AddressEvidence, error) {
	table := ""
	switch dim {
	case swtele.DimARP:
		table = "arp"
	case swtele.DimMAC:
		table = "fdb"
	default:
		return nil, fmt.Errorf("sqlite: unsupported address dimension %q", dim)
	}
	out := []workflow.AddressEvidence{}
	err := h.transaction(ctx, true, func(tx *sql.Tx) error {
		if err := checkDetailed(ctx, tx, batch); err != nil {
			return err
		}
		// Exact addresses and stable IDs take precedence over display names.
		q := `WITH matches AS (
			SELECT m.host,m.name,m.%[1]s AS source,
			CASE WHEN m.host=?2 THEN 1 WHEN t.device_id=?2 THEN 2 ELSE 3 END AS priority
			FROM hist_member m JOIN hist_table t ON t.id=m.%[1]s
			WHERE m.batch=?1 AND (m.host=?2 OR t.device_id=?2 OR m.name=?2 COLLATE NOCASE)
			) SELECT count(*),coalesce(min(source),'') FROM matches WHERE priority=(SELECT min(priority) FROM matches)`
		var n int
		var source string
		if err := tx.QueryRowContext(ctx, fmt.Sprintf(q, table), batch, strings.TrimSpace(device)).Scan(&n, &source); err != nil {
			return storageError("find historical device", err)
		}
		switch n {
		case 0:
			return fmt.Errorf("%w: %s", workflow.ErrNoDevice, device)
		case 1:
		default:
			return fmt.Errorf("sqlite: ambiguous historical device %q", device)
		}
		return readAddresses(ctx, tx, fmt.Sprintf(allAddresses, table)+" AND a.source=? ORDER BY a.ordinal", []any{batch, source}, batch, func(x workflow.AddressEvidence) { out = append(out, x) }, nil)
	})
	return out, err
}

const addressFields = `SELECT m.host,t.device_id,m.name,t.sampled,t.coverage,t.dimension,a.ip,a.mac,a.port,a.vlan,a.vrf,a.kind,a.remote,a.incomplete,a.age,0 `
const allAddresses = addressFields + ` FROM hist_member m JOIN hist_table t ON t.id=m.%s JOIN hist_address a ON a.source=t.id WHERE m.batch=?`

// Select one version per reporting host, then seek to the composite
// (address,source) key. This also bounds searches for frequently seen MACs
// which can recur in thousands of historical versions.
const addressByIP = addressFields + ` FROM hist_member m CROSS JOIN hist_address a INDEXED BY hist_lookup_ip ON a.source=m.arp AND a.ip=?
 CROSS JOIN hist_table t ON t.id=a.source WHERE m.batch=? ORDER BY m.host,a.ordinal`
const addressByMAC = addressFields + ` FROM json_each(?) needle CROSS JOIN hist_member m
 CROSS JOIN hist_address a INDEXED BY hist_lookup_mac ON a.source=m.%s AND a.mac=needle.value
 CROSS JOIN hist_table t ON t.id=a.source WHERE m.batch=? ORDER BY m.host,a.ordinal`

func visitAddresses(ctx context.Context, tx *sql.Tx, batch string, ip netip.Addr, mac swtele.MAC, visit func(workflow.AddressEvidence)) error {
	tables := []string{"arp", "fdb"}
	var macs []string
	switch {
	case ip.IsValid():
		matched := func(x workflow.AddressEvidence) {
			visit(x)
			if !x.ARP.Incomplete && !x.ARP.MAC.IsZero() {
				macs = append(macs, x.ARP.MAC.String())
			}
		}
		if err := readAddresses(ctx, tx, addressByIP, []any{ip.Unmap().String(), batch}, batch, matched, nil); err != nil {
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

func readAddresses(ctx context.Context, tx *sql.Tx, query string, args []any, batch string, visit func(workflow.AddressEvidence), counts map[string]map[string]int) error {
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

func readAddress(r *sql.Rows, cardinality *int) (workflow.AddressEvidence, error) {
	var x workflow.AddressEvidence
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
	} else {
		e := swtele.MACEntry{MAC: mac, VLAN: vlan, Port: port, Kind: swtele.MACKind(kind)}
		if remote.Valid {
			var err error
			e.Remote, err = netip.ParseAddr(remote.String)
			if err != nil {
				return x, fmt.Errorf("sqlite: remote: %w", err)
			}
		}
		x.FDB = &e
	}
	return x, nil
}
