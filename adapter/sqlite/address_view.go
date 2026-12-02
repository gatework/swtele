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
	if err := targetedAddresses(ctx, tx, batch, targets, add, counts); err != nil {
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

// Materialize the small set of requested addresses before loading hits and
// their complete forwarding-table port cardinalities.
func targetedAddresses(ctx context.Context, tx *sql.Tx, batch string, targets []string, visit func(workflow.AddressEvidence), counts map[string]map[string]int) error {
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
	args := []any{batch, string(ipJSON), string(macJSON)}
	const chosen = `WITH fleet AS MATERIALIZED (SELECT host,arp,fdb FROM hist_member WHERE batch=?),
    ips(ip) AS (SELECT value FROM json_each(?)), macs(mac) AS (SELECT value FROM json_each(?)),
    bindings AS MATERIALIZED (
       SELECT a.source,a.ordinal,a.mac,a.incomplete FROM ips CROSS JOIN hist_address a INDEXED BY hist_lookup_ip ON a.ip=ips.ip
         JOIN fleet f ON f.arp=a.source WHERE a.ip IS NOT NULL
       UNION SELECT a.source,a.ordinal,a.mac,a.incomplete FROM macs CROSS JOIN hist_address a INDEXED BY hist_lookup_mac ON a.mac=macs.mac JOIN fleet f ON f.arp=a.source
    ), needles(mac) AS (SELECT mac FROM macs UNION SELECT mac FROM bindings WHERE incomplete=0 AND mac<>''),
    hits AS MATERIALIZED (SELECT a.source,a.ordinal,a.port_key FROM needles CROSS JOIN hist_address a INDEXED BY hist_lookup_mac ON a.mac=needles.mac JOIN fleet f ON f.fdb=a.source),
    wanted(source,ordinal) AS (
       SELECT source,ordinal FROM bindings UNION SELECT source,ordinal FROM hits
    ) SELECT t.host,t.device_id,'',t.sampled,t.coverage,t.dimension,a.ip,a.mac,a.port,a.vlan,a.vrf,a.kind,a.remote,a.incomplete,a.age,coalesce(c.n,0)
    FROM wanted w CROSS JOIN hist_address a ON a.source=w.source AND a.ordinal=w.ordinal CROSS JOIN hist_table t ON t.id=w.source
    LEFT JOIN hist_port c ON c.source=a.source AND c.port_key=a.port_key
    ORDER BY t.host,t.dimension,a.ordinal`
	return readAddresses(ctx, tx, chosen, args, batch, visit, counts)
}
