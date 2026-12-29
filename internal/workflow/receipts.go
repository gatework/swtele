package workflow

import (
	"net/netip"
	"slices"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
)

// StoredReceipt records the covered dimensions of an existing observation.
func StoredReceipt(d *swtele.Device, source cache.Source, dims []evidence.Dimension) cache.Receipt {
	if len(dims) == 0 {
		dims = d.Coverage.Dimensions()
	}
	r := cache.Receipt{Device: d.Identity.Clone(), Source: source, Dimensions: make([]cache.DimensionReceipt, 0, len(dims))}
	for _, dim := range dims {
		observation := observationFrom(d.Acquisition[dim], source)
		observation.Dimension, observation.Status, observation.ObservedAt = dim, d.Coverage.Status(dim), d.Collected[dim]
		if len(observation.Commands) == 0 && (observation.Status == evidence.StatusNotRequested || observation.Status == evidence.StatusUnsupported) {
			observation.Source = cache.SourceUnavailable
		}
		r.Dimensions = append(r.Dimensions, observation)
	}
	r.Identity = cache.ObservationIdentity(r.Dimensions)
	return r
}

// Identity and provenance are independent of both persistence outcomes.
func admitsCapture(rc *cache.Receipt, d *swtele.Device) bool {
	if rc == nil {
		return true
	}
	if ledger.IdentityConflict(*rc) {
		rc.Failure = failure.CodeDrifted
		return false
	}
	if !receiptIdentity(rc, d) || duplicateDimensions(rc) {
		rc.Failure = failure.CodeProtocol
		return false
	}
	for _, dr := range rc.Dimensions {
		if dr.Status.Usable() && ledger.DimensionStatus(dr) == evidence.StatusNotRequested {
			rc.Failure = failure.CodeProtocol
			return false
		}
	}
	return true
}

func duplicateDimensions(rc *cache.Receipt) bool {
	seen := make(map[evidence.Dimension]bool, len(rc.Dimensions))
	for _, dr := range rc.Dimensions {
		if seen[dr.Dimension] {
			return true
		}
		seen[dr.Dimension] = true
	}
	return false
}

// parsedReceipt reconciles device command outcomes with the decoder's assessment
// of their contents. A CLI can reject a command even if its transport succeeded.
func parsedReceipt(r *cache.Receipt, d *swtele.Device) bool {
	complete := r.Failure == ""
	for i, dim := range r.Dimensions {
		if dim.Status == evidence.StatusUnsupported || dim.Status == evidence.StatusNotRequested && len(dim.Commands) == 0 {
			continue
		}
		if dim.Status.Usable() {
			dim.Status = ledger.DimensionStatus(dim)
		}
		status := d.ObserveAcquisition(dim)
		r.Dimensions[i].Status = status
		if !status.Complete() {
			complete = false
		}
	}
	if !complete && r.Failure == "" {
		r.Failure = failure.CodeIncomplete
	}
	return complete
}

func receiptMatches(rc *cache.Receipt, d *swtele.Device) bool {
	return !ledger.IdentityConflict(*rc) && receiptIdentity(rc, d)
}

func receiptIdentity(rc *cache.Receipt, d *swtele.Device) bool {
	return (rc.Source == "" || rc.Source == cache.SourceCollected || rc.Source == cache.SourceReused) && d.SameObservation(rc.Device)
}

func receiptIndex(receipts []cache.Receipt) map[netip.Addr]*cache.Receipt {
	index := make(map[netip.Addr]*cache.Receipt, len(receipts))
	for i, r := range receipts {
		if index[r.Device.Mgmt] != nil || duplicateDimensions(&receipts[i]) {
			index[r.Device.Mgmt] = &cache.Receipt{Device: r.Device, Source: cache.SourceUnavailable, Failure: failure.CodeProtocol}
			continue
		}
		index[r.Device.Mgmt] = &receipts[i]
	}
	return index
}

// A silent omission is a failed target, even if other devices were fresh.
// Reject ambiguous or unsolicited responses before decoding or publishing.
func (cr *CollectResult) checkRefresh(hosts []netip.Addr) error {
	type response struct{ capture, receipt bool }
	selected := make(map[netip.Addr]response, len(hosts))
	for _, h := range hosts {
		if _, ok := selected[h]; ok {
			return failure.New(failure.CodeProtocol, "refresh").Because("duplicate_target")
		}
		selected[h] = response{}
	}
	for _, r := range cr.Receipts {
		h := r.Device.Mgmt
		state, ok := selected[h]
		if !ok || state.receipt || reusedEvidence(r) {
			return failure.New(failure.CodeProtocol, "refresh").Because("unexpected_receipt")
		}
		state.receipt = true
		selected[h] = state
	}
	for _, c := range cr.Captures {
		state, ok := selected[c.Host]
		if !ok || state.capture || len(cr.Receipts) != 0 && !state.receipt {
			return failure.New(failure.CodeProtocol, "refresh").Because("unexpected_capture")
		}
		state.capture = true
		selected[c.Host] = state
	}
	for _, host := range cr.Failed {
		addr, err := netip.ParseAddr(host)
		if state, ok := selected[addr]; err != nil || !ok || state.capture {
			return failure.New(failure.CodeProtocol, "refresh").Because("unexpected_failure")
		}
	}
	// Reconstruct from membership so duplicate reports and silent omissions
	// have the same, deterministic representation.
	cr.Failed = nil
	for h, state := range selected {
		if !state.capture {
			cr.Failed = append(cr.Failed, h.String())
		}
	}
	slices.Sort(cr.Failed)
	return nil
}

// Cache hits are selected before the Refresher is invoked. A live read or
// a refresh of the remaining stale targets must not quietly reuse them.
func reusedEvidence(r cache.Receipt) bool {
	if r.Source == cache.SourceReused {
		return true
	}
	for _, dim := range r.Dimensions {
		if dim.Source == cache.SourceReused || slices.ContainsFunc(dim.Commands, func(cmd cache.CommandReceipt) bool { return cmd.Source == cache.SourceReused }) {
			return true
		}
	}
	return false
}
