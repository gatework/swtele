package sqlite

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/gatework/netops/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
)

// A batch inherits the same device ID when its observation is unchanged.
// A resampled device gets fresh table metadata but reuses unchanged prefix sets.
func writeRouteIndex(ctx context.Context, tx *sql.Tx, id string, d *swtele.Device) error {
	facts := *d
	facts.L3.Forwarding, facts.L3.ARP, facts.L2.MACs, facts.Logs = nil, nil, nil, nil
	facts.System = swtele.System{Hostname: d.System.Hostname, Model: d.System.Model, ModelFrom: d.System.ModelFrom}
	facts.Interfaces = swtele.Interfaces{}
	for _, port := range d.Interfaces.All() {
		p := *port
		p.Counters, p.Rates, p.Flap, p.Optics = swtele.Counters{}, swtele.Rates{}, swtele.Flap{}, nil
		facts.Interfaces.Add(&p)
	}
	body, err := json.Marshal(&facts)
	if err != nil {
		return storageError("encode routing context", err)
	}
	digest, err := ledger.ForwardingDigest(d)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO hist_route_model(device,facts,digest,forwarding) VALUES(?,?,?,?)",
		id, body, evidence.DigestOf(body), digest); err != nil {
		return storageError("index routing context", err)
	}
	for i := range d.L3.Forwarding {
		t := &d.L3.Forwarding[i]
		source := t.Source()
		routes, err := writeRouteSet(ctx, tx, t, source)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO hist_route_table(device,vrf,family,sampled,coverage,source,routes) VALUES(?,?,?,?,?,?,?)",
			id, cmp.Or(t.VRF, "default"), t.Family, nanos(t.ObservedAt), t.Coverage, source, routes); err != nil {
			return storageError("index routing table", err)
		}
	}
	return nil
}

func writeRouteSet(ctx context.Context, tx *sql.Tx, t *swtele.ForwardingTable, source string) (evidence.Digest, error) {
	body, err := json.Marshal(t.Entries)
	if err != nil {
		return "", storageError("encode route set", err)
	}
	id := evidence.DigestOf(body)
	res, err := tx.ExecContext(ctx, "INSERT INTO hist_route_set(id) VALUES(?) ON CONFLICT DO NOTHING", id)
	if err != nil {
		return "", storageError("register route set", err)
	}
	n, err := res.RowsAffected()
	if err != nil || n == 0 {
		return id, storageError("register route set", err)
	}
	stmt, err := tx.PrepareContext(ctx, "INSERT INTO hist_route_entry(routes,bits,network,ordinal,payload,digest) VALUES(?,?,?,?,?,?)")
	if err != nil {
		return "", storageError("prepare route prefix index", err)
	}
	defer stmt.Close()
	for ordinal, e := range t.Entries {
		if !e.Eligible(source) || !e.Prefix.IsValid() {
			continue
		}
		network := e.Prefix.Masked().Addr().AsSlice()
		payload, err := json.Marshal(e)
		if err != nil {
			return "", storageError("encode route entry", err)
		}
		if _, err := stmt.ExecContext(ctx, id, e.Prefix.Bits(), hex.EncodeToString(network), ordinal, payload, evidence.DigestOf(payload)); err != nil {
			return "", storageError("index route prefix", err)
		}
	}
	return id, nil
}

// Migrate retained models once per content digest, irrespective of how many
// publications reference them. Read-only queries never initiate this work.
func backfillRouteIndex(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, `SELECT d.id,d.model FROM hist_device d
		WHERE NOT EXISTS(SELECT 1 FROM hist_route_model r WHERE r.device=d.id)`)
	if err != nil {
		return storageError("select routing models to migrate", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var body []byte
		if err := rows.Scan(&id, &body); err != nil {
			return storageError("read archived routing model", err)
		}
		if string(evidence.DigestOf(body)) != id {
			return errors.New("sqlite: archived routing model digest mismatch")
		}
		var d swtele.Device
		if err := json.Unmarshal(body, &d); err != nil {
			return storageError("decode archived routing model", err)
		}
		if err := writeRouteIndex(ctx, tx, id, &d); err != nil {
			return err
		}
	}
	return storageError("iterate archived routing models", rows.Err())
}
