package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele/ledger"
)

func (s *Store) readReceipts(ctx context.Context, batch string, m *ledger.Manifest) error {
	if m.ReceiptDigest == "" {
		return nil
	}
	body, err := s.root.Read(ctx, s.batchDir+"/"+batch+"/receipts.json", deviceLimit)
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
