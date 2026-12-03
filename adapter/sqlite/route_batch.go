package sqlite

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"

	"github.com/gatework/netops/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
)

// LoadRouteBatch reconstructs the evidence needed by one host or CIDR query.
// A false indexed result permits replay from the authoritative batch when a
// historical projection is unavailable. Read-only opens never build the index.
func LoadRouteBatch(ctx context.Context, root string, p BatchPoint, destination netip.Prefix, vrf string, sel *ledger.Selection) (*ledger.Ledger, ledger.Manifest, bool, error) {
	target := swtele.CanonicalRoutePrefix(destination)
	if !target.IsValid() {
		return nil, ledger.Manifest{}, false, errors.New("sqlite: invalid route prefix")
	}
	if !p.Detail {
		return nil, ledger.Manifest{}, false, fmt.Errorf("%w: detailed history expired for %s", ledger.ErrNoBatch, p.ID)
	}
	var l *ledger.Ledger
	var m ledger.Manifest
	err := Read(ctx, root, func(db *sql.DB) error {
		l, m = nil, ledger.Manifest{}
		return (&History{db: db}).transaction(ctx, true, func(tx *sql.Tx) error {
			var err error
			l, m, err = readRouteBatch(ctx, tx, p, target, vrf, sel)
			return err
		})
	})
	return l, m, l != nil && err == nil, err
}

func readRouteBatch(ctx context.Context, tx *sql.Tx, p BatchPoint, target netip.Prefix, vrf string, sel *ledger.Selection) (*ledger.Ledger, ledger.Manifest, error) {
	var m ledger.Manifest
	found, err := hasTable(ctx, tx, "hist_route_model")
	if err != nil || !found {
		return nil, m, err
	}
	if _, err := schemaVersion(ctx, tx); err != nil {
		return nil, m, err
	}
	var at int64
	var detail bool
	err = tx.QueryRowContext(ctx, "SELECT at,detail FROM hist_batch WHERE batch=?", p.ID).Scan(&at, &detail)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, m, nil
	}
	if err != nil {
		return nil, m, storageError("read route publication", err)
	}
	if !detail {
		return nil, m, fmt.Errorf("%w: detailed history expired for %s", ledger.ErrNoBatch, p.ID)
	}
	if p.At.IsZero() {
		p.At = stamp(at)
	}
	p.legacy = true
	m, err = archivedManifest(ctx, tx, p)
	if err != nil {
		return nil, m, err
	}
	var total, indexed int
	err = tx.QueryRowContext(ctx, `SELECT count(*), count(r.device) FROM hist_member m
		LEFT JOIN hist_route_model r ON r.device=m.device WHERE m.batch=?`, p.ID).Scan(&total, &indexed)
	if err != nil {
		return nil, m, storageError("check route projection", err)
	}
	if total != len(m.Devices) {
		return nil, m, errors.New("sqlite: incomplete route batch member set")
	}
	if indexed != total || sel != nil && len(m.Index) != len(m.Devices) {
		return nil, m, nil
	}
	hosts := m.Devices
	if sel != nil {
		hosts = m.ReadHosts(*sel)
	}
	hostsJSON, err := json.Marshal(hosts)
	if err != nil {
		return nil, m, storageError("encode selected route devices", err)
	}
	r := routeReplay{target: target, vrf: vrf, arp: make(map[netip.Addr]bool)}
	if err := r.loadModels(ctx, tx, m, string(hostsJSON), hosts); err != nil {
		return nil, m, err
	}
	if err := r.loadRoutes(ctx, tx, m.Batch, string(hostsJSON)); err != nil {
		return nil, m, err
	}
	if err := r.loadAddresses(ctx, tx, m.Batch); err != nil {
		return nil, m, err
	}
	return m.IndexedLedger(r.devices), m, nil
}

type routeReplay struct {
	target  netip.Prefix
	vrf     string
	devices []*swtele.Device
	byHost  map[string]*swtele.Device
	arp     map[netip.Addr]bool
}

func (r *routeReplay) loadModels(ctx context.Context, tx *sql.Tx, m ledger.Manifest, keys string, hosts []string) error {
	const q = `SELECT m.host,r.facts,r.digest,r.forwarding FROM json_each(?2) k
		CROSS JOIN hist_member m ON m.batch=?1 AND m.host=k.value
		JOIN hist_route_model r ON r.device=m.device`
	rows, err := tx.QueryContext(ctx, q, m.Batch, keys)
	if err != nil {
		return storageError("select route device models", err)
	}
	defer rows.Close()
	r.byHost = make(map[string]*swtele.Device, len(hosts))
	for rows.Next() {
		var host, digest, forward string
		var body []byte
		if err := rows.Scan(&host, &body, &digest, &forward); err != nil {
			return storageError("read route device", err)
		}
		if string(evidence.DigestOf(body)) != digest || m.ForwardingDigests[host] != "" && string(m.ForwardingDigests[host]) != forward {
			return errors.New("sqlite: route projection digest mismatch")
		}
		var d swtele.Device
		if err := json.Unmarshal(body, &d); err != nil {
			return storageError("decode route device", err)
		}
		if host != d.Identity.Mgmt.String() {
			return errors.New("sqlite: route projection identity mismatch")
		}
		d.L3.Lookups = slices.DeleteFunc(d.L3.Lookups, func(obs swtele.RouteObservation) bool {
			return !r.target.IsSingleIP() || obs.Destination.Unmap() != r.target.Addr()
		})
		r.byHost[host] = &d
	}
	if err := rows.Err(); err != nil {
		return storageError("read route device models", err)
	}
	for _, host := range hosts {
		d := r.byHost[host]
		if d == nil {
			return fmt.Errorf("sqlite: missing projected route device %s", host)
		}
		r.devices = append(r.devices, d)
	}
	return nil
}

type deviceRouteScope struct {
	host, vrf string
}

type routeTableProjection struct {
	set     string
	table   *swtele.ForwardingTable
	entries map[int]swtele.ForwardingEntry
}

func (r *routeReplay) loadRoutes(ctx context.Context, tx *sql.Tx, batch, keys string) error {
	const q = `SELECT m.host,t.vrf,t.coverage,t.sampled,t.source,t.routes FROM json_each(?2) k
		CROSS JOIN hist_member m ON m.batch=?1 AND m.host=k.value
		JOIN hist_route_table t ON t.device=m.device AND t.family=?3 ORDER BY m.host,t.vrf`
	family := swtele.RouteFamily(r.target.Addr())
	type header struct {
		scope       deviceRouteScope
		coverage    evidence.Status
		sampled     sql.NullInt64
		source, set string
	}
	headers, err := scanRows(ctx, tx, func(rows *sql.Rows) (header, error) {
		var h header
		err := rows.Scan(&h.scope.host, &h.scope.vrf, &h.coverage, &h.sampled, &h.source, &h.set)
		return h, storageError("read route table header", err)
	}, q, batch, keys, family)
	if err != nil {
		return err
	}
	tables := make(map[deviceRouteScope]*routeTableProjection, len(headers))
	for _, h := range headers {
		t := &swtele.ForwardingTable{VRF: h.scope.vrf, Family: family, Coverage: h.coverage, IndexedSource: h.source}
		if h.sampled.Valid {
			t.ObservedAt = stamp(h.sampled.Int64)
		}
		tables[h.scope] = &routeTableProjection{table: t, set: h.set, entries: make(map[int]swtele.ForwardingEntry)}
	}
	if err := r.fetchPrefixes(ctx, tx, tables); err != nil {
		return err
	}
	for _, h := range headers {
		pr := tables[h.scope]
		for _, ordinal := range slices.Sorted(maps.Keys(pr.entries)) {
			pr.table.Entries = append(pr.table.Entries, pr.entries[ordinal])
		}
		d := r.byHost[h.scope.host]
		d.L3.Forwarding = append(d.L3.Forwarding, *pr.table)
	}
	return nil
}

func (r *routeReplay) loadAddresses(ctx context.Context, tx *sql.Tx, batch string) error {
	if r.target.IsSingleIP() {
		r.arp[r.target.Addr()] = true
	}
	var needles []string
	for ip := range r.arp {
		if ip.Is4() {
			needles = append(needles, ip.String())
		}
	}
	if len(needles) == 0 {
		return nil
	}
	return targetedAddresses(ctx, tx, batch, needles, len(r.devices), func(x workflow.AddressEvidence) {
		d := r.byHost[x.Mgmt]
		if d == nil {
			return
		}
		if x.ARP != nil {
			d.L3.ARP = append(d.L3.ARP, *x.ARP)
		}
		if x.FDB != nil {
			d.L2.MACs = append(d.L2.MACs, *x.FDB)
		}
	}, nil)
}

func (r *routeReplay) observations(visit func(deviceRouteScope, swtele.NextHop, netip.Addr)) {
	for _, d := range r.devices {
		for _, o := range d.L3.Lookups {
			for _, n := range o.Entry.NextHops {
				visit(deviceRouteScope{d.Identity.Mgmt.String(), cmp.Or(o.VRF, "default")}, n, o.Destination)
			}
		}
	}
}
