package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/netip"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
)

func loadAddressTables(ctx context.Context, tx *sql.Tx, batch string, devs map[string]*swtele.Device, targets []string) (map[string]map[string]int, error) {
	if len(targets) == 0 {
		return nil, restoreAddresses(ctx, tx, batch, devs)
	}
	counts := map[string]map[string]int{}
	var missingCount bool
	var ownerErr error
	add := func(row workflow.AddressEvidence) {
		d := devs[row.Mgmt]
		if d == nil {
			ownerErr = fmt.Errorf("sqlite: unknown forwarding table owner %s", row.Mgmt)
			return
		}
		if row.ARP != nil {
			d.L3.ARP = append(d.L3.ARP, *row.ARP)
		}
		if row.FDB != nil {
			d.L2.MACs = append(d.L2.MACs, *row.FDB)
			if row.FDB.OnPort() && counts[row.Mgmt][swtele.InterfaceKey(row.FDB.Port)] <= 0 {
				missingCount = true
			}
		}
	}
	var multiple bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM hist_batch LIMIT 1 OFFSET 1)").Scan(&multiple); err != nil {
		return nil, storageError("check address history depth", err)
	}
	var probeLimit int
	if multiple {
		probeLimit = len(devs)
	}
	if err := targetedAddresses(ctx, tx, batch, targets, probeLimit, add, counts); err != nil {
		return nil, err
	}
	if ownerErr != nil {
		return nil, ownerErr
	}
	if !missingCount {
		return counts, nil
	}
	// Older incomplete cardinality indexes cannot establish a unique access
	// port. Recompute using every recorded row of the same publication.
	for _, d := range devs {
		d.L3.ARP = nil
		d.L2.MACs = nil
	}
	return nil, restoreAddresses(ctx, tx, batch, devs)
}

// targetedAddresses restores requested ARP/FDB rows and their full port
// cardinalities. Long-lived addresses use current batch table versions.
func targetedAddresses(ctx context.Context, tx *sql.Tx, batch string, targets []string, probeLimit int, visit func(workflow.AddressEvidence), counts map[string]map[string]int) error {
	var ips, macs []string
	for _, target := range targets {
		if ip, err := netip.ParseAddr(target); err == nil {
			ip = ip.Unmap()
			ips = append(ips, ip.String())
			if ip.Is4() {
				ips = append(ips, netip.AddrFrom16(ip.As16()).String())
			}
			continue
		}
		m, err := swtele.ParseMAC(target)
		if err != nil {
			return fmt.Errorf("sqlite: invalid address target: %w", err)
		}
		macs = append(macs, m.String())
	}
	ipJSON, err := json.Marshal(ips)
	if err != nil {
		return fmt.Errorf("sqlite: encode IPs: %w", err)
	}
	macJSON, err := json.Marshal(macs)
	if err != nil {
		return fmt.Errorf("sqlite: encode MACs: %w", err)
	}
	query := sparseAddressSQL
	args := []any{batch, string(ipJSON), string(macJSON)}
	if probeLimit > 0 {
		probe, values := commonMACQuery, []any{string(macJSON), probeLimit}
		if len(ips) != 0 {
			probe, values = commonAddressQuery, []any{batch, string(ipJSON), string(macJSON), probeLimit}
		}
		var common bool
		if err := tx.QueryRowContext(ctx, probe, values...).Scan(&common); err != nil {
			return storageError("check address frequency", err)
		}
		if common {
			query = mixedAddressSQL
			args = append(args, probeLimit)
		}
	}
	return readAddresses(ctx, tx, query, args, batch, visit, counts)
}

// Probe only the fleetSize+1st index entry. Most queries contain exclusively
// sparse targets and can use the smaller statement without compiling both plans.
const commonMACQuery = `SELECT EXISTS(SELECT 1 FROM json_each(?1) k WHERE EXISTS(
    SELECT 1 FROM hist_address a WHERE a.mac=k.value LIMIT 1 OFFSET ?2))`

// Test IP frequency first, so finding a hot IP never enumerates all its
// historical ARP bindings. A sparse IP can still resolve to a hot MAC.
const commonAddressQuery = `WITH ips(ip) AS (SELECT value FROM json_each(?2))
    SELECT CASE WHEN EXISTS(SELECT 1 FROM ips WHERE EXISTS(
        SELECT 1 FROM hist_address a WHERE a.ip=ips.ip LIMIT 1 OFFSET ?4))
    THEN 1 ELSE EXISTS(SELECT 1 FROM (
        SELECT value AS mac FROM json_each(?3) UNION
        SELECT a.mac FROM ips CROSS JOIN hist_address a INDEXED BY hist_lookup_ip ON a.ip=ips.ip
          WHERE a.ip IS NOT NULL AND a.incomplete=0 AND a.mac<>''
            AND +a.source IN (SELECT arp FROM hist_member WHERE batch=?1)
    ) k WHERE EXISTS(SELECT 1 FROM hist_address a WHERE a.mac=k.mac LIMIT 1 OFFSET ?4)) END`

const targetKeys = `WITH fleet AS MATERIALIZED (SELECT arp,fdb FROM hist_member WHERE batch=?),
    ips(ip) AS (SELECT value FROM json_each(?)), macs(mac) AS (SELECT value FROM json_each(?)),
`

const sparseAddressSQL = targetKeys + `    bindings AS MATERIALIZED (
       SELECT a.source,a.ordinal,a.mac,a.incomplete FROM ips CROSS JOIN hist_address a INDEXED BY hist_lookup_ip ON a.ip=ips.ip
         JOIN fleet f ON f.arp=a.source WHERE a.ip IS NOT NULL
       UNION SELECT a.source,a.ordinal,a.mac,a.incomplete FROM macs CROSS JOIN hist_address a INDEXED BY hist_lookup_mac ON a.mac=macs.mac JOIN fleet f ON f.arp=a.source
    ), needles(mac) AS (SELECT mac FROM macs UNION SELECT mac FROM bindings WHERE incomplete=0 AND mac<>''),
    hits AS MATERIALIZED (SELECT a.source,a.ordinal,a.port_key FROM needles CROSS JOIN hist_address a INDEXED BY hist_lookup_mac ON a.mac=needles.mac JOIN fleet f ON f.fdb=a.source),
` + storedAddressRows

const storedAddressRows = `    wanted(source,ordinal) AS (
       SELECT source,ordinal FROM bindings UNION SELECT source,ordinal FROM hits
    ) SELECT t.host,t.device_id,'',t.sampled,t.coverage,t.dimension,a.ip,a.mac,a.port,a.vlan,a.vrf,a.kind,a.remote,a.incomplete,a.age,coalesce(c.n,0)
    FROM wanted w CROSS JOIN hist_address a ON a.source=w.source AND a.ordinal=w.ordinal CROSS JOIN hist_table t ON t.id=w.source
    LEFT JOIN hist_port c ON c.source=a.source AND c.port_key=a.port_key
    ORDER BY t.host,t.dimension,a.ordinal`

var mixedAddressSQL = targetKeys + `    bindings AS MATERIALIZED (
        SELECT * FROM (` + addressMatches("ips", "ip", "arp") + `)
        UNION SELECT * FROM (` + addressMatches("macs", "mac", "arp") + `)
    ), needles(mac) AS (SELECT mac FROM macs UNION SELECT mac FROM bindings WHERE incomplete=0 AND mac<>''),
    hits AS MATERIALIZED (` + addressMatches("needles", "mac", "fdb") + `),
` + storedAddressRows

// addressMatches bounds the frequency probe to the size of the current fleet.
// Sparse addresses visit their few index entries; common addresses seek one
// composite (address,source) key per device, independent of history depth.
func addressMatches(keys, column, member string) string {
	// Only internal CTE, column and index names are formatted. Targets are bound.
	const query = `WITH keys AS MATERIALIZED (
        SELECT k.%[2]s AS target, EXISTS(
            SELECT 1 FROM hist_address probe INDEXED BY hist_lookup_%[2]s
            WHERE probe.%[2]s=k.%[2]s LIMIT 1 OFFSET ?4
        ) AS common FROM %[1]s k
    )
    SELECT a.source,a.ordinal,a.mac,a.incomplete FROM keys k
    CROSS JOIN hist_address a INDEXED BY hist_lookup_%[2]s ON a.%[2]s=k.target
    WHERE NOT k.common AND a.%[2]s IS NOT NULL AND +a.source IN (SELECT %[3]s FROM fleet)
    UNION ALL
    SELECT a.source,a.ordinal,a.mac,a.incomplete FROM keys k
    CROSS JOIN fleet f CROSS JOIN hist_address a INDEXED BY hist_lookup_%[2]s
        ON a.%[2]s=k.target AND a.source=f.%[3]s
    WHERE k.common AND a.%[2]s IS NOT NULL`
	// Unary + keeps fleet membership a result filter on the sparse branch.
	return fmt.Sprintf(query, keys, column, member)
}
