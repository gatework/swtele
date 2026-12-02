package store

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/evidence"
	nstore "github.com/gatework/netops/store"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
)

func (s *Store) readReceipts(ctx context.Context, batch string, m *ledger.Manifest) error {
	if m.ReceiptDigest == "" {
		return nil
	}
	body, err := s.root.Read(ctx, "ledger/"+batch+"/receipts.json", deviceLimit)
	if err != nil {
		return fmt.Errorf("store: load receipts: %w", err)
	}
	if evidence.DigestOf(body) != m.ReceiptDigest {
		return errors.New("store: collection receipt digest mismatch")
	}
	if err := json.Unmarshal(body, &m.Receipts); err != nil {
		return fmt.Errorf("store: decode receipts: %w", err)
	}
	return nil
}

type legacyObservation struct {
	receipt    cache.Receipt
	unverified bool
}

type legacyObservations map[string]legacyObservation

func (s *Store) legacyAcquisition(ctx context.Context, m ledger.Manifest) (legacyObservations, error) {
	out := legacyObservations{}
	if m.Schema != 1 || m.Refreshed == nil && m.Parent == "" && m.ReplayedFrom == "" && len(m.Receipts) == 0 {
		return out, nil
	}
	for _, h := range m.Devices {
		out[h] = legacyObservation{unverified: true}
	}
	eligible := maps.Clone(m.Inputs)
	replaced := map[string]bool{}
	seen := map[string]bool{m.Batch: true}
	for {
		out.include(m.Receipts, eligible, len(seen) == 1)
		if m.Refreshed != nil && len(m.Refreshed.Dims) == 0 {
			for _, h := range m.Refreshed.Hosts {
				replaced[h] = true
			}
		}
		parent := cmp.Or(m.ReplayedFrom, m.Parent)
		if parent == "" && m.Refreshed == nil && len(m.Receipts) == 0 {
			out.trustOffline(eligible, replaced)
		}
		if parent == "" || seen[parent] || len(eligible) == 0 {
			return out, nil
		}
		seen[parent] = true
		// Old derived batches kept only this round's receipts. A retained
		// ancestor can prove an observation only for the very same raw input.
		m = ledger.Manifest{}
		if err := s.root.ReadJSON(ctx, "ledger/"+parent+"/manifest.json", manifestLimit, &m); err != nil {
			if errors.Is(err, nstore.ErrNotFound) {
				return out, nil
			}
			return nil, fmt.Errorf("store: read legacy parent: %w", err)
		}
		maps.DeleteFunc(eligible, func(host string, digest evidence.Digest) bool {
			return digest == "" || digest != m.Inputs[host]
		})
		if len(eligible) == 0 {
			return out, nil
		}
		if err := s.readReceipts(ctx, parent, &m); err != nil {
			return nil, err
		}
	}
}

func (out legacyObservations) include(receipts []cache.Receipt, eligible map[string]evidence.Digest, current bool) {
	for _, rc := range receipts {
		host := rc.Device.Mgmt.String()
		if rc.Stored && rc.Source == cache.SourceCollected && (current || eligible[host] != "") {
			obs := out[host]
			obs.receipt = mergeLegacyDimensions(obs.receipt, rc)
			out[host] = obs
		}
	}
}

// The same untouched offline input retains decoder-only coverage.
func (out legacyObservations) trustOffline(eligible map[string]evidence.Digest, replaced map[string]bool) {
	for host := range eligible {
		if obs, ok := out[host]; ok && !replaced[host] {
			obs.unverified = false
			if len(obs.receipt.Dimensions) == 0 {
				delete(out, host)
			} else {
				out[host] = obs
			}
		}
	}
}

func mergeLegacyDimensions(latest, older cache.Receipt) cache.Receipt {
	if len(latest.Dimensions) == 0 {
		return older
	}
	dims := slices.Clone(latest.Dimensions)
	for _, observation := range older.Dimensions {
		if !slices.ContainsFunc(dims, func(d cache.DimensionReceipt) bool { return d.Dimension == observation.Dimension }) {
			dims = append(dims, observation)
		}
	}
	latest.Dimensions = dims
	return latest
}

func (obs legacyObservation) apply(d *swtele.Device) {
	for _, dim := range obs.receipt.Dimensions {
		d.ObserveAcquisition(dim)
	}
	if obs.unverified {
		d.MarkUnverifiedPlan()
	}
}
