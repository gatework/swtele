package workflow

import (
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
)

// ObservationRef identifies a dimension in a ledger batch. CollectionID is
// present only when the corresponding evidence can be addressed independently.
type ObservationRef struct {
	Batch        string             `json:"batch"`
	DeviceKey    string             `json:"device_key,omitempty"`
	Mgmt         string             `json:"mgmt,omitempty"`
	Port         string             `json:"port,omitempty"`
	Dimension    evidence.Dimension `json:"dimension,omitempty"`
	Coverage     evidence.Status    `json:"coverage"`
	ObservedAt   time.Time          `json:"observed_at,omitzero"`
	Source       string             `json:"source"`
	CollectionID string             `json:"collection_id,omitempty"`
	Gap          string             `json:"gap,omitempty"`
}

// MeasurementIndex shares the round and receipt lookup across a page of facts.
type MeasurementIndex struct {
	view     *View
	observed batchObservations
	receipts map[netip.Addr]*cache.Receipt
}

// Measurements builds a read-only index. A nil view has no comparison baseline.
func (v *View) Measurements() *MeasurementIndex {
	if v == nil || v.Ledger == nil {
		return nil
	}
	return &MeasurementIndex{view: v, observed: observations(v), receipts: receiptIndex(v.Manifest.Receipts)}
}

// Ref keeps the original dimension clock even when a scoped refresh inherited
// the device. A historical clock on an excluded dimension grants no new value.
func (x *MeasurementIndex) Ref(d *swtele.Device, port string, dim evidence.Dimension) ObservationRef {
	r := ObservationRef{Port: port, Dimension: dim, Coverage: evidence.StatusNotRequested, Source: "unavailable"}
	if x == nil || d == nil {
		r.Gap = "device_missing"
		return r
	}
	r.Batch, r.Mgmt, r.DeviceKey = x.view.Ledger.Batch, d.Identity.Mgmt.String(), swtele.ObservationKey(d.Identity)
	if x.view.Ledger.ByMgmt(d.Identity.Mgmt) != x.view.Ledger.ViewOf(d) {
		r.Gap = "identity_mismatch"
		return r
	}
	r.ObservedAt = d.CollectedAt(dim).UTC()
	r.Coverage = d.Coverage.Status(dim)
	if round := x.observed.round; round != nil {
		r.Coverage = round.Status(d, dim)
		r.Gap = round.HostGap(r.Mgmt)
	}
	if r.Gap == "" && !r.Coverage.Complete() {
		r.Gap = string(r.Coverage)
	}
	if r.ObservedAt.IsZero() && r.Gap == "" {
		r.Gap = "missing_time"
	}
	if !r.ObservedAt.IsZero() {
		r.Source = string(cache.SourceStored)
	}
	if r.Gap == "" {
		x.bindSource(&r, d)
	}
	return r
}

// A command collection ID is not necessarily the published collection ID.
// Require exact command witnesses before linking to the published member.
func (x *MeasurementIndex) bindSource(r *ObservationRef, d *swtele.Device) {
	acquired, known := d.Acquisition[r.Dimension]
	if known {
		switch {
		case acquired.IdentityConflict():
			r.Gap = "identity_mismatch"
			return
		case unavailableSource(acquired.Source) || acquired.HasFallback():
			r.Gap = "evidence_unavailable"
			return
		case reusedDimension(acquired):
			r.Source = string(cache.SourceReused)
		}
	}
	rc := x.receipts[d.Identity.Mgmt]
	if rc == nil {
		return
	}
	if !receiptMatches(rc, d) {
		r.Gap = "identity_mismatch"
		return
	}
	i := slices.IndexFunc(rc.Dimensions, func(dr cache.DimensionReceipt) bool {
		return dr.Dimension == r.Dimension
	})
	if i < 0 {
		r.Gap = "missing_receipt"
		return
	}
	dr := rc.Dimensions[i]
	if !dr.ObservedAt.Equal(r.ObservedAt) {
		r.Gap = "receipt_time_mismatch"
		return
	}
	if rc.Source == cache.SourceReused || reusedDimension(dr) || r.Source == string(cache.SourceReused) {
		r.Source = string(cache.SourceReused)
	} else if dr.Source == cache.SourceCollected {
		r.Source = string(cache.SourceCollected)
	}
	if !known || len(dr.Commands) == 0 {
		return
	}
	if !SameObservation(dr, acquired) {
		r.Gap = "receipt_mismatch"
		return
	}
	if r.Source == string(cache.SourceCollected) && rc.BatchStored {
		r.CollectionID = x.view.Manifest.CollectionID
	}
}

func reusedDimension(dr cache.DimensionReceipt) bool {
	return dr.Source == cache.SourceReused || slices.ContainsFunc(dr.Commands, func(c cache.CommandReceipt) bool {
		return c.Source == cache.SourceReused
	})
}

// Inherited readings can be linked to a known collection only by matching
// physical observations. A shared address, timestamp or parent is insufficient.
func (x *MeasurementIndex) inheritSource(s, p *MeasurementSample, d, old *swtele.Device) {
	if p.CollectionID == "" || p.Gap != "" || s.CollectionID != "" || !s.ObservedAt.Equal(p.ObservedAt) {
		return
	}
	refreshed := x.view.Manifest.Refreshed
	inherited := refreshed != nil && (s.Gap == "out_of_scope" ||
		s.Gap == "not_requested" && len(refreshed.Dims) != 0 && !slices.Contains(refreshed.Dims, s.Dimension))
	reused := s.Gap == "" && s.Source == string(cache.SourceReused)
	if (inherited || reused) && SameObservation(d.Acquisition[s.Dimension], old.Acquisition[s.Dimension]) {
		s.CollectionID = p.CollectionID
	}
}
