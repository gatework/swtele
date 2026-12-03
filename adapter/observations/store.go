package observations

import (
	"context"
	"database/sql"
	_ "embed" // Embed the component schema.
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/overlay"
)

//go:embed schema.sql
var schema string

// Init installs the observation schema in the shared database.
func Init(ctx context.Context, db *sql.DB) error {
	var ready bool
	if err := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM pragma_table_info('observation_publications') WHERE name='batch')").Scan(&ready); err != nil {
		return fmt.Errorf("observations: inspect schema: %w", err)
	}
	if ready {
		return nil
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("observations: begin schema migration: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var legacy bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='observation_publications') AND NOT EXISTS(SELECT 1 FROM pragma_table_info('observation_publications') WHERE name='batch')`).Scan(&legacy); err != nil {
		return fmt.Errorf("observations: inspect publication schema: %w", err)
	}
	if legacy {
		if _, err := tx.ExecContext(ctx, `ALTER TABLE observation_publications RENAME TO observation_publications_legacy;
   DROP INDEX IF EXISTS observations_publication_age; DROP INDEX IF EXISTS observations_publication_snapshot`); err != nil {
			return fmt.Errorf("observations: migrate publication keys: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, schema); err != nil {
		return fmt.Errorf("observations: create schema: %w", err)
	}
	if legacy {
		if _, err := tx.ExecContext(ctx, `INSERT INTO observation_publications(kind,origin,batch,published_ns,snapshot_id) SELECT kind,origin,'@time/'||published_ns,published_ns,snapshot_id FROM observation_publications_legacy; DROP TABLE observation_publications_legacy`); err != nil {
			return fmt.Errorf("observations: preserve timestamped versions: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("observations: commit schema: %w", err)
	}
	return nil
}

// Save atomically binds the publication to a content-addressed observation snapshot.
// Reusing a publication timestamp with different contents is a conflict.
func Save(ctx context.Context, db *sql.DB, publishedAt time.Time, s overlay.Snapshot) error {
	return SaveBatch(ctx, db, "@time/"+strconv.FormatInt(publishedAt.UnixNano(), 10), publishedAt, s)
}

// SaveBatch pins one source version to the immutable ledger batch ID.
func SaveBatch(ctx context.Context, db *sql.DB, batch string, publishedAt time.Time, s overlay.Snapshot) error {
	if batch == "" || publishedAt.IsZero() {
		return errors.New("observations: invalid publication")
	}
	refs, err := SourceDigests([]overlay.Snapshot{s})
	if err != nil {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("observations: begin publication: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := bindSource(ctx, tx, batch, publishedAt, s, refs[s.Origin]); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("observations: commit publication: %w", err)
	}
	return nil
}

func writeFacts(ctx context.Context, tx *sql.Tx, id int64, s overlay.Snapshot) error {
	insert, err := tx.PrepareContext(ctx, "INSERT INTO observation_facts(snapshot_id,family,ordinal,fact) VALUES(?,?,?,?)")
	if err != nil {
		return fmt.Errorf("observations: prepare insert: %w", err)
	}
	defer insert.Close()
	for _, err := range []func() error{
		func() error { return insertFacts(ctx, insert, id, "evidence", s.Evidence) },
		func() error { return insertFacts(ctx, insert, id, "binding", s.Bindings) },
		func() error { return insertFacts(ctx, insert, id, "vtep", s.VTEPs) },
		func() error { return insertFacts(ctx, insert, id, "peer", s.Peers) },
		func() error { return insertFacts(ctx, insert, id, "segment", s.Segments) },
		func() error { return insertFacts(ctx, insert, id, "ap", s.APs) },
	} {
		if err := err(); err != nil {
			return err
		}
	}
	return nil
}

func insertFacts[T any](ctx context.Context, stmt *sql.Stmt, id int64, family string, facts []T) error {
	for i, f := range facts {
		b, err := json.Marshal(f)
		if err != nil {
			return fmt.Errorf("observations: encode %s: %w", family, err)
		}
		if _, err := stmt.ExecContext(ctx, id, family, i, string(b)); err != nil {
			return fmt.Errorf("observations: store %s: %w", family, err)
		}
	}
	return nil
}

// Latest returns the latest version of each source available at the cutoff.
// A zero cutoff reads the latest publication.
func Latest(ctx context.Context, db *sql.DB, at time.Time) ([]overlay.Snapshot, error) {
	return readVersions(ctx, db, at, netip.Addr{}, overlay.Scope{}, false, "", "")
}

// Find uses the IP and MAC indexes to fetch the matching bindings and their
// supporting facts from a single database read transaction.
func Find(ctx context.Context, db *sql.DB, at time.Time, ip netip.Addr, scope overlay.Scope) (overlay.Result, error) {
	if !ip.IsValid() {
		return overlay.Result{}, errors.New("observations: invalid lookup IP")
	}
	s, err := readVersions(ctx, db, at, ip.Unmap(), scope, false, "", "")
	if err != nil {
		return overlay.Result{}, err
	}
	return overlay.Locate(s, ip, scope), nil
}

// Exact returns the external sources explicitly bound to this publication.
func Exact(ctx context.Context, db *sql.DB, at time.Time) ([]overlay.Snapshot, error) {
	return readVersions(ctx, db, at, netip.Addr{}, overlay.Scope{}, true, "", "")
}

// FindExact performs an indexed lookup in the named publication only.
func FindExact(ctx context.Context, db *sql.DB, at time.Time, ip netip.Addr, scope overlay.Scope, maxSkew ...time.Duration) (overlay.Result, error) {
	if !ip.IsValid() {
		return overlay.Result{}, errors.New("observations: invalid lookup IP")
	}
	s, err := readVersions(ctx, db, at, ip.Unmap(), scope, true, "", "")
	if err != nil {
		return overlay.Result{}, err
	}
	return overlay.Locate(s, ip, scope, maxSkew...), nil
}

// Batch returns only the versions explicitly bound to this exact ledger.
func Batch(ctx context.Context, db *sql.DB, batch string) ([]overlay.Snapshot, error) {
	if batch == "" {
		return nil, errors.New("observations: empty batch ID")
	}
	return readVersions(ctx, db, time.Time{}, netip.Addr{}, overlay.Scope{}, false, batch, "")
}

// FindBatch resolves an IP from this exact ledger's indexed external facts.
func FindBatch(ctx context.Context, db *sql.DB, batch string, ip netip.Addr, scope overlay.Scope, maxSkew ...time.Duration) (overlay.Result, error) {
	if !ip.IsValid() || batch == "" {
		return overlay.Result{}, errors.New("observations: missing lookup IP or batch ID")
	}
	s, err := readVersions(ctx, db, time.Time{}, ip.Unmap(), scope, false, batch, "")
	if err != nil {
		return overlay.Result{}, err
	}
	return overlay.Locate(s, ip, scope, maxSkew...), nil
}

// FindMACBatch resolves every observed association of a MAC in the chosen ledger.
func FindMACBatch(ctx context.Context, db *sql.DB, batch string, mac swtele.MAC, scope overlay.Scope, maxSkew ...time.Duration) (overlay.Result, error) {
	if mac.IsZero() || mac.Multicast() || batch == "" {
		return overlay.Result{}, errors.New("observations: missing unicast MAC or batch ID")
	}
	s, err := readVersions(ctx, db, time.Time{}, netip.Addr{}, scope, false, batch, mac.String())
	if err != nil {
		return overlay.Result{}, err
	}
	return overlay.LocateMAC(s, mac, scope, maxSkew...), nil
}

type version struct {
	id int64
	s  overlay.Snapshot
}

func selected(ctx context.Context, tx *sql.Tx, at time.Time, origin string, exact bool, batch string) ([]version, error) {
	var until any
	if !at.IsZero() {
		until = at.UnixNano()
	}
	query := `SELECT s.id,s.kind,s.origin,s.observed_ns FROM observation_snapshots s
		JOIN (SELECT kind,origin,snapshot_id,ROW_NUMBER() OVER (PARTITION BY kind,origin ORDER BY published_ns DESC, batch DESC) AS n
		FROM observation_publications WHERE (? IS NULL OR published_ns<=?) AND (?='' OR origin=?)) p ON s.id=p.snapshot_id
		WHERE p.n=1 ORDER BY s.origin,s.kind`
	args := []any{until, until, origin, origin}
	if batch != "" {
		query = `SELECT s.id,s.kind,s.origin,s.observed_ns FROM observation_publications p JOIN observation_snapshots s ON s.id=p.snapshot_id WHERE p.batch=? AND (?='' OR p.origin=?) ORDER BY s.origin,s.kind`
		args = []any{batch, origin, origin}
	} else if exact {
		var count int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(DISTINCT batch) FROM observation_publications WHERE published_ns=?", until).Scan(&count); err != nil {
			return nil, fmt.Errorf("observations: check batch timestamp: %w", err)
		}
		if count > 1 {
			return nil, errors.New("observations: multiple batches have this publication time; specify a batch ID")
		}
		query = `SELECT s.id,s.kind,s.origin,s.observed_ns FROM observation_publications p JOIN observation_snapshots s ON p.snapshot_id=s.id WHERE p.published_ns=? AND (?='' OR p.origin=?) ORDER BY s.origin,s.kind`
		args = []any{until, origin, origin}
	}
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("observations: select versions: %w", err)
	}
	defer rows.Close()
	var out []version
	for rows.Next() {
		var v version
		var t sql.NullInt64
		if err := rows.Scan(&v.id, &v.s.Kind, &v.s.Origin, &t); err != nil {
			return nil, fmt.Errorf("observations: read version: %w", err)
		}
		if t.Valid {
			v.s.At = time.Unix(0, t.Int64).UTC()
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("observations: versions: %w", err)
	}
	return out, nil
}

type factFilter struct {
	ips, macs []string
	scope     overlay.Scope
}

func readVersions(ctx context.Context, db *sql.DB, at time.Time, ip netip.Addr, sc overlay.Scope, exact bool, batch, mac string) ([]overlay.Snapshot, error) {
	filter := factFilter{scope: sc}
	if ip.IsValid() {
		filter.ips = []string{ip.String()}
	}
	if mac != "" {
		filter.macs = []string{mac}
	}
	return readFiltered(ctx, db, at, exact, batch, filter)
}

// BatchTargets fetches matching bindings and supporting facts once for all requested
// addresses. Consumers apply their scope and evidence window when resolving each address.
func BatchTargets(ctx context.Context, db *sql.DB, batch string, targets []string) ([]overlay.Snapshot, error) {
	if batch == "" {
		return nil, errors.New("observations: empty batch ID")
	}
	var filter factFilter
	for _, q := range targets {
		if ip, err := netip.ParseAddr(q); err == nil {
			filter.ips = append(filter.ips, ip.Unmap().String())
			continue
		}
		if mac, err := swtele.ParseMAC(q); err == nil && !mac.IsZero() && !mac.Multicast() {
			filter.macs = append(filter.macs, mac.String())
		}
	}
	if len(filter.ips)+len(filter.macs) == 0 {
		return nil, nil
	}
	return readFiltered(ctx, db, time.Time{}, false, batch, filter)
}
func readFiltered(ctx context.Context, db *sql.DB, at time.Time, exact bool, batch string, filter factFilter) ([]overlay.Snapshot, error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("observations: begin read: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	versions, err := selected(ctx, tx, at, filter.scope.Origin, exact, batch)
	if err != nil {
		return nil, err
	}
	var out []overlay.Snapshot
	for _, v := range versions {
		if err := readFacts(ctx, tx, &v, filter); err != nil {
			return nil, err
		}
		out = append(out, v.s)
	}
	return out, nil
}

func readFacts(ctx context.Context, tx *sql.Tx, v *version, filter factFilter) error {
	query := "SELECT family,fact FROM observation_facts WHERE snapshot_id=? ORDER BY family,ordinal"
	args := []any{v.id}
	if len(filter.ips)+len(filter.macs) > 0 {
		ips, err := json.Marshal(filter.ips)
		if err != nil {
			return fmt.Errorf("observations: encode IPs: %w", err)
		}
		macs, err := json.Marshal(filter.macs)
		if err != nil {
			return fmt.Errorf("observations: encode MACs: %w", err)
		}
		query = `WITH matching AS MATERIALIZED (
			SELECT f.mac FROM json_each(?1) q CROSS JOIN observation_facts f INDEXED BY observations_binding_ip
			WHERE f.snapshot_id=?3 AND f.family='binding' AND f.ip=q.value
			AND (?4='' OR vrf=?4) AND (?5=0 OR vlan=?5) AND (?6=0 OR vni=?6)
			UNION SELECT f.mac FROM json_each(?2) q CROSS JOIN observation_facts f INDEXED BY observations_binding_mac
			WHERE f.snapshot_id=?3 AND f.family='binding' AND f.mac=q.value
			AND (?4='' OR vrf=?4) AND (?5=0 OR vlan=?5) AND (?6=0 OR vni=?6)
		), bindings AS MATERIALIZED (
            SELECT ordinal,fact,device,json_extract(fact,'$.remote_vtep') AS remote,
                json_extract(fact,'$.ap') AS ap FROM matching m CROSS JOIN observation_facts f INDEXED BY observations_binding_mac
            WHERE f.snapshot_id=?3 AND f.family='binding' AND f.mac=m.mac
        )
        SELECT family,fact FROM (
            SELECT 'binding' AS family,ordinal,fact FROM bindings
            UNION ALL SELECT family,ordinal,fact FROM observation_facts f WHERE f.snapshot_id=?3 AND f.family='vtep'
                AND (json_extract(f.fact,'$.address') IN (SELECT remote FROM bindings WHERE remote IS NOT NULL)
                     OR json_extract(f.fact,'$.primary') IN (SELECT remote FROM bindings WHERE remote IS NOT NULL))
            UNION ALL SELECT family,ordinal,fact FROM observation_facts f WHERE f.snapshot_id=?3 AND f.family='peer'
                AND (device,json_extract(f.fact,'$.address')) IN (SELECT device,remote FROM bindings WHERE remote IS NOT NULL)
            UNION ALL SELECT family,ordinal,fact FROM observation_facts f WHERE f.snapshot_id=?3 AND f.family='ap'
                AND (device,json_extract(f.fact,'$.name')) IN (SELECT device,ap FROM bindings WHERE ap IS NOT NULL)
        ) ORDER BY family,ordinal`
		args = []any{string(ips), string(macs), v.id, filter.scope.VRF, filter.scope.VLAN, filter.scope.VNI}
	}
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("observations: select facts: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var fam string
		var b []byte
		if err := rows.Scan(&fam, &b); err != nil {
			return fmt.Errorf("observations: read fact: %w", err)
		}
		if err := unpack(&v.s, fam, b); err != nil {
			return fmt.Errorf("observations: decode %s: %w", fam, err)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("observations: facts: %w", err)
	}
	return nil
}

func unpack(s *overlay.Snapshot, family string, b []byte) error {
	switch family {
	case "evidence":
		return appendFact(&s.Evidence, b)
	case "binding":
		return appendFact(&s.Bindings, b)
	case "vtep":
		return appendFact(&s.VTEPs, b)
	case "peer":
		return appendFact(&s.Peers, b)
	case "segment":
		return appendFact(&s.Segments, b)
	case "ap":
		return appendFact(&s.APs, b)
	}
	return fmt.Errorf("observations: unsupported fact family %q", family)
}

func appendFact[T any](list *[]T, b []byte) error {
	var x T
	if err := json.Unmarshal(b, &x); err != nil {
		return fmt.Errorf("decode fact: %w", err)
	}
	*list = append(*list, x)
	return nil
}

// Prune removes external publications strictly before cutoff and releases
// snapshots whose last publication expired.
func Prune(ctx context.Context, db *sql.DB, cutoff time.Time) (int64, error) {
	return PrunePublications(ctx, db, cutoff, false)
}

// PrunePublications counts expired source publications and releases unreferenced
// snapshots when preview is false.
func PrunePublications(ctx context.Context, db *sql.DB, cutoff time.Time, preview bool) (int64, error) {
	if cutoff.IsZero() {
		return 0, nil
	}
	if preview {
		var n int64
		if err := db.QueryRowContext(ctx, "SELECT count(*) FROM observation_publications WHERE published_ns<?", cutoff.UnixNano()).Scan(&n); err != nil {
			return 0, fmt.Errorf("observations: count publications: %w", err)
		}
		return n, nil
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("observations: begin prune: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	r, err := tx.ExecContext(ctx, "DELETE FROM observation_publications WHERE published_ns<?", cutoff.UnixNano())
	if err != nil {
		return 0, fmt.Errorf("observations: prune publications: %w", err)
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM observation_snapshots WHERE NOT EXISTS(SELECT 1 FROM observation_publications p WHERE p.snapshot_id=observation_snapshots.id)"); err != nil {
		return 0, fmt.Errorf("observations: prune facts: %w", err)
	}
	n, err := r.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("observations: count pruned: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("observations: commit prune: %w", err)
	}
	return n, nil
}

// InstallArchiveSchema installs this adapter's schema inside the caller's migration transaction.
func InstallArchiveSchema(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, schema); err != nil {
		return fmt.Errorf("install archive schema: %w", err)
	}
	return nil
}
