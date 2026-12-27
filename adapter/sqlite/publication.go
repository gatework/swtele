package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
)

// ErrBatchConflict reports different publications sharing one batch ID.
var ErrBatchConflict = errors.New("sqlite: 历史索引与所选台账不一致")

func verifyModel(m ledger.Manifest, d *swtele.Device) error {
	host := d.Identity.Mgmt.String()
	if idx, ok := m.Index[host]; ok && (!d.SameObservation(idx.Identity) || !d.Observed.Equal(idx.Observed)) {
		return fmt.Errorf("%w: observation identity for %s in %s", ErrBatchConflict, host, m.Batch)
	}
	if err := m.VerifyForwarding(d); err != nil {
		return fmt.Errorf("%w: %w", ErrBatchConflict, err)
	}
	return nil
}

// Verify the supplied ledger independently of its manifest. This also binds
// in-memory imports which do not have a file store to compute the model digests.
func verifiedManifest(ctx context.Context, m ledger.Manifest, l *ledger.Ledger) (ledger.Manifest, error) {
	if l == nil || l.Batch != m.Batch || !l.At.Equal(m.At) || m.Batch == "" || m.At.IsZero() {
		return ledger.Manifest{}, fmt.Errorf("%w: invalid projection for batch %q", ErrBatchConflict, m.Batch)
	}
	if m.Schema != swtele.Schema {
		return ledger.Manifest{}, fmt.Errorf("sqlite: batch %s schema %d: %w", m.Batch, m.Schema, ledger.ErrRebuildRequired)
	}
	models := make(map[string]evidence.Digest, l.Len())
	for _, d := range l.Devices() {
		if err := ctx.Err(); err != nil {
			return ledger.Manifest{}, fmt.Errorf("sqlite: verify batch %s: %w", m.Batch, err)
		}
		host := d.Identity.Mgmt.String()
		if !d.Identity.Mgmt.IsValid() || models[host] != "" {
			return ledger.Manifest{}, fmt.Errorf("%w: duplicate or invalid host %s in %s", ErrBatchConflict, host, m.Batch)
		}
		if err := verifyModel(m, d); err != nil {
			return ledger.Manifest{}, err
		}
		b, err := ledger.MarshalDevice(d)
		if err != nil {
			return ledger.Manifest{}, err
		}
		models[host] = evidence.DigestOf(b)
	}
	if m.DeviceDigests != nil && !maps.Equal(m.DeviceDigests, models) {
		return ledger.Manifest{}, fmt.Errorf("%w: device models of %s", ErrBatchConflict, m.Batch)
	}
	m.DeviceDigests = models
	hosts := slices.Sorted(maps.Keys(models))
	if m.Devices == nil && len(hosts) > 0 {
		m.Devices = hosts
	} else if !slices.Equal(m.Devices, hosts) {
		return ledger.Manifest{}, fmt.Errorf("%w: members of %s", ErrBatchConflict, m.Batch)
	}
	return m, nil
}

// createPublication reserves the batch inside the transaction that installs its
// projections. The manifest digest binds the original device and receipt files.
// It survives pruning, so a replay cannot overwrite or resurrect expired detail.
func createPublication(ctx context.Context, tx *sql.Tx, m ledger.Manifest) (bool, error) {
	receipts, err := json.Marshal(m.Receipts)
	if err != nil {
		return false, storageError("encode batch receipts", err)
	}
	if m.ReceiptDigest == "" && len(m.Receipts) > 0 {
		m.ReceiptDigest = evidence.DigestOf(receipts)
	}
	if m.ReceiptDigest != "" && evidence.DigestOf(receipts) != m.ReceiptDigest {
		return false, fmt.Errorf("%w: receipts of %s", ErrBatchConflict, m.Batch)
	}
	body, err := json.Marshal(m)
	if err != nil {
		return false, storageError("encode batch", err)
	}
	p := BatchPoint{ID: m.Batch, At: m.At, Digest: evidence.DigestOf(body)}
	res, err := tx.ExecContext(ctx, `INSERT INTO hist_batch(batch,at,detail,manifest,receipts,digest)
		VALUES(?,?,1,?,?,?) ON CONFLICT(batch) DO NOTHING`, p.ID, p.At.UnixNano(), body, receipts, p.Digest)
	if err != nil {
		return false, storageError("create batch", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, storageError("check batch insertion", err)
	}
	if n == 0 {
		_, _, _, err = publication(ctx, tx, p)
		return false, err
	}
	return true, nil
}

// VerifyPublication checks the checkpoint and member references without
// loading the model bodies or address rows of every retained publication.
func (h *History) VerifyPublication(ctx context.Context, p BatchPoint) error {
	return h.transaction(ctx, true, func(tx *sql.Tx) error {
		body, _, detail, err := publication(ctx, tx, p)
		if err != nil || !detail {
			return err
		}
		// A valid manifest can outlive a damaged projection. Check the exact
		// member set and its references without materializing the device models.
		var manifest struct {
			Devices []string `json:"devices"`
		}
		if err := json.Unmarshal(body, &manifest); err != nil {
			return storageError("read batch members", err)
		}
		const members = "SELECT m.host" + memberSources + " ORDER BY m.host"
		hosts, err := scanRows(ctx, tx, func(rows *sql.Rows) (string, error) {
			var host string
			err := rows.Scan(&host)
			return host, storageError("read member", err)
		}, members, swtele.DimARP, swtele.DimMAC, p.ID)
		if err != nil {
			return err
		}
		if !slices.Equal(hosts, manifest.Devices) {
			return fmt.Errorf("%w: archived members of %s", ErrBatchConflict, p.ID)
		}
		return nil
	})
}

// VerifyDetail checks that an archived publication can reproduce each original
// device before its file copy is discarded. After intentional detail expiry
// only the immutable checkpoint remains.
func (h *History) VerifyDetail(ctx context.Context, p BatchPoint) error {
	return h.transaction(ctx, true, func(tx *sql.Tx) error {
		body, receipts, detail, err := publication(ctx, tx, p)
		if err != nil || !detail {
			return err
		}
		m, err := decodeArchivedManifest(p, body, receipts)
		if err != nil {
			return err
		}
		_, _, err = replayDevices(ctx, tx, m, nil)
		return err
	})
}

func publication(ctx context.Context, q rowQuerier, p BatchPoint) ([]byte, []byte, bool, error) {
	var at int64
	var detail bool
	var digest evidence.Digest
	var body, receipts []byte
	err := q.QueryRowContext(ctx, "SELECT at,detail,digest,manifest,receipts FROM hist_batch WHERE batch=?", p.ID).
		Scan(&at, &detail, &digest, &body, &receipts)
	if err != nil {
		return nil, nil, false, storageError("read batch", err)
	}
	if p.At.UnixNano() != at || !digest.Valid() || p.Digest != "" && digest != p.Digest {
		return nil, nil, false, fmt.Errorf("%w: %s", ErrBatchConflict, p.ID)
	}
	if detail && evidence.DigestOf(body) != digest || !detail && (body != nil || receipts != nil) {
		return nil, nil, false, fmt.Errorf("%w: %s", ErrBatchConflict, p.ID)
	}
	if detail {
		var proof struct {
			ReceiptDigest evidence.Digest `json:"receipt_sha256"`
		}
		if err := json.Unmarshal(body, &proof); err != nil {
			return nil, nil, false, storageError("read batch proof", err)
		}
		if proof.ReceiptDigest != "" && proof.ReceiptDigest != evidence.DigestOf(receipts) || proof.ReceiptDigest == "" && string(receipts) != "null" && string(receipts) != "[]" {
			return nil, nil, false, fmt.Errorf("%w: receipts of %s", ErrBatchConflict, p.ID)
		}
	}
	return body, receipts, detail, nil
}
