package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
)

// inheritMembers copies only references for unchanged devices. If the
// parent's detail has expired, the file ledger can seed the entire batch.
func inheritMembers(ctx context.Context, tx *sql.Tx, m ledger.Manifest, l *ledger.Ledger) (map[string]bool, error) {
	if m.Parent == "" || m.Refreshed == nil {
		return map[string]bool{}, nil
	}
	if m.Parent == m.Batch {
		return nil, fmt.Errorf("%w: self-referencing batch %s", ErrBatchConflict, m.Batch)
	}
	fresh := map[string]bool{}
	for _, host := range m.Refreshed.Hosts {
		fresh[host] = true
	}
	inherited := slices.DeleteFunc(slices.Clone(m.Devices), func(h string) bool { return fresh[h] })
	if len(inherited) == 0 {
		return map[string]bool{}, nil
	}
	var detail bool
	var body []byte
	var digest evidence.Digest
	err := tx.QueryRowContext(ctx, "SELECT detail,manifest,digest FROM hist_batch WHERE batch=?", m.Parent).Scan(&detail, &body, &digest)
	if errors.Is(err, sql.ErrNoRows) || err == nil && !detail {
		return map[string]bool{}, nil
	}
	if err != nil {
		return nil, storageError("look up inherited batch", err)
	}
	var parent struct {
		Devices map[string]evidence.Digest `json:"devices_sha256"`
	}
	if evidence.DigestOf(body) != digest {
		return nil, fmt.Errorf("%w: parent manifest %s", ErrBatchConflict, m.Parent)
	}
	if err := json.Unmarshal(body, &parent); err != nil {
		return nil, storageError("read parent model digests", err)
	}
	// An address can be reused by a new observation generation. Only reuse
	// an unchanged model, as proved by both complete device digests.
	for _, host := range inherited {
		if parent.Devices[host] != m.DeviceDigests[host] {
			return nil, fmt.Errorf("%w: inherited member %s of %s", ErrBatchConflict, host, m.Batch)
		}
	}
	hosts, err := json.Marshal(inherited)
	if err != nil {
		return nil, storageError("encode inherited membership", err)
	}
	const copyMembers = `INSERT INTO hist_member(batch,host,name,device,arp,fdb)
 SELECT ?,m.host,m.name,m.device,m.arp,m.fdb` + memberSources + `
 AND m.host IN (SELECT value FROM json_each(?)) RETURNING host,name,device,coalesce(arp,''),coalesce(fdb,'')`
	rows, err := tx.QueryContext(ctx, copyMembers, m.Batch, swtele.DimARP, swtele.DimMAC, m.Parent, string(hosts))
	if err != nil {
		return nil, storageError("inherit version references", err)
	}
	defer rows.Close()
	unchanged := make(map[string]bool, len(inherited))
	for rows.Next() {
		var ref memberReference
		if err := rows.Scan(&ref.host, &ref.name, &ref.model, &ref.arp, &ref.fdb); err != nil {
			return nil, storageError("read inherited references", err)
		}
		if err := ref.verify(l.Device(ref.host)); err != nil {
			return nil, fmt.Errorf("sqlite: inherited member %s of %s: %w", ref.host, m.Batch, err)
		}
		unchanged[ref.host] = true
	}
	if err := rows.Err(); err != nil {
		return nil, storageError("verify inherited membership", err)
	}
	if len(unchanged) != len(inherited) {
		return nil, fmt.Errorf("%w: inherited member missing from %s", ErrBatchConflict, m.Parent)
	}
	return unchanged, nil
}

type memberReference struct {
	host, name      string
	model, arp, fdb string
}

// A valid parent manifest does not guarantee that its references still
// address the corresponding versions. Verify the copied keys against the
// supplied ledger without reading the parent's model or address rows.
func (ref memberReference) verify(d *swtele.Device) error {
	if d == nil || d.Name() != ref.name {
		return ErrBatchConflict
	}
	_, body, err := archiveModel(d)
	if err != nil {
		return err
	}
	if string(evidence.DigestOf(body)) != ref.model {
		return ErrBatchConflict
	}
	a, err := tableDigest(d, swtele.DimARP)
	if err != nil {
		return err
	}
	f, err := tableDigest(d, swtele.DimMAC)
	if err != nil {
		return err
	}
	if ref.arp == "" && omittedTable(d, swtele.DimARP) {
		a = ""
	}
	if ref.fdb == "" && omittedTable(d, swtele.DimMAC) {
		f = ""
	}
	if ref.arp != a || ref.fdb != f {
		return ErrBatchConflict
	}
	return nil
}
