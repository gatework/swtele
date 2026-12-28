package ledger

import (
	"slices"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/failure"
)

// IdentityConflict rejects an explicit mismatch even if the receipt's summary
// predates command-level identity checks. An unavailable proof is not a match.
func IdentityConflict(r cache.Receipt) bool {
	return r.IdentityConflict()
}

// DimensionConflict checks both the dimension and its physical observations.
func DimensionConflict(d cache.DimensionReceipt) bool {
	return d.IdentityConflict()
}

// CaptureConflict checks the wire observations before they become device facts.
func CaptureConflict(c capture.Capture) bool {
	return slices.ContainsFunc(c.Outputs, func(o capture.Output) bool {
		return o.Identity == cache.IdentityMismatch || o.Failure == failure.CodeDrifted
	})
}
