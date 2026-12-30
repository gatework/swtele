package ledger

import (
	"maps"
	"slices"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/swtele"
)

// Round describes which hosts and dimensions this batch itself observed.
type Round struct {
	online     bool
	hosts      map[string]bool
	failures   map[string]string
	dimensions []evidence.Dimension
	receipts   map[string]*cache.Receipt
}

// Round indexes the coverage of this acquisition independently of inherited devices.
func (m Manifest) Round() Round {
	r := Round{hosts: map[string]bool{}, failures: map[string]string{}, receipts: map[string]*cache.Receipt{}}
	hosts, failed := m.SourceHosts, m.Failed
	if hosts == nil {
		hosts = m.Devices
	}
	if m.Refreshed != nil {
		r.online = true
		hosts, failed, r.dimensions = m.Refreshed.Hosts, m.Refreshed.Failed, m.Refreshed.Dims
	}
	for _, h := range hosts {
		r.hosts[h] = true
	}
	for _, h := range failed {
		r.failures[h] = "observation_failed"
	}
	for _, h := range m.Unsupported {
		r.failures[h] = "unsupported"
	}
	for i := range m.Receipts {
		rc := &m.Receipts[i]
		h := rc.Device.Mgmt.String()
		if r.receipts[h] != nil {
			// An ambiguous identity cannot prove which observation was stored.
			r.failures[h] = "observation_failed"
			continue
		}
		r.receipts[h] = rc
		if rc.Failure == failure.CodeUnsupported {
			r.failures[h] = "unsupported"
		} else if IdentityConflict(*rc) {
			r.failures[h] = "identity_mismatch"
		} else if rc.Source == cache.SourceUnavailable && r.failures[h] == "" {
			r.failures[h] = "observation_failed"
		}
	}
	return r
}

// HostGap is empty when this round has an observation for the host.
func (r Round) HostGap(h string) string {
	if reason := r.failures[h]; reason != "" {
		return reason
	}
	if !r.hosts[h] {
		return "out_of_scope"
	}
	return ""
}

// Status limits decoder coverage to dimensions actually sampled in this round.
func (r Round) Status(d *swtele.Device, dim evidence.Dimension) evidence.Status {
	host := d.Identity.Mgmt.String()
	rc := r.receipts[host]
	if r.HostGap(host) != "" {
		return evidence.StatusNotRequested
	}
	if dim == swtele.DimConfig {
		return r.configStatus(d, rc)
	}
	if !r.includes(dim) {
		return evidence.StatusNotRequested
	}
	if rc == nil {
		return d.Coverage.Status(dim)
	}
	if !d.SameObservation(rc.Device) || !sampled(rc.Source) {
		return evidence.StatusNotRequested
	}
	return admittedStatus(d.Coverage.Status(dim), receiptStatus(rc, dim))
}

// Coverage restricts the model to the observations available in this round.
func (r Round) Coverage(d *swtele.Device) evidence.Coverage {
	host := d.Identity.Mgmt.String()
	rc := r.receipts[host]
	if r.HostGap(host) != "" || rc != nil && !d.SameObservation(rc.Device) {
		return evidence.Coverage{}
	}
	c := r.coverage(rc, d.Coverage)
	if status := r.configStatus(d, rc); status != c.Status(swtele.DimConfig) {
		c = c.With(swtele.DimConfig, status)
	}
	return c
}

// SampleCoverage applies the same rules to compact samples that retain the
// observation key instead of the complete device identity.
func (r Round) SampleCoverage(host, key string, decoded evidence.Coverage) evidence.Coverage {
	rc := r.receipts[host]
	if r.HostGap(host) != "" || rc != nil && swtele.ObservationKey(rc.Device) != key {
		return evidence.Coverage{}
	}
	return r.coverage(rc, decoded)
}

func (r Round) includes(dim evidence.Dimension) bool {
	return len(r.dimensions) == 0 || slices.Contains(r.dimensions, dim)
}

func admittedStatus(decoded, observed evidence.Status) evidence.Status {
	if observed == evidence.StatusNotRequested {
		return observed
	}
	return evidence.Worse(decoded, observed)
}

func (r Round) coverage(rc *cache.Receipt, decoded evidence.Coverage) evidence.Coverage {
	if len(r.dimensions) == 0 && rc == nil {
		return decoded
	}
	var statuses map[evidence.Dimension]evidence.Status
	if rc == nil {
		statuses = make(map[evidence.Dimension]evidence.Status, len(r.dimensions))
		for _, dim := range r.dimensions {
			if status := decoded.Status(dim); status != evidence.StatusNotRequested {
				statuses[dim] = status
			}
		}
	} else {
		if !sampled(rc.Source) {
			return evidence.Coverage{}
		}
		// A failed command may have no decoded field. Start from the receipt
		// and keep duplicate dimensions excluded until the entire scan ends.
		statuses = make(map[evidence.Dimension]evidence.Status, len(rc.Dimensions))
		for _, dr := range rc.Dimensions {
			dim := dr.Dimension
			if !r.includes(dim) {
				continue
			}
			if _, duplicate := statuses[dim]; duplicate {
				statuses[dim] = evidence.StatusNotRequested
				continue
			}
			statuses[dim] = admittedStatus(decoded.Status(dim), DimensionStatus(dr))
		}
		maps.DeleteFunc(statuses, func(_ evidence.Dimension, status evidence.Status) bool { return status == evidence.StatusNotRequested })
	}
	c, err := evidence.NewCoverage(statuses)
	if err != nil {
		// Invalid in-memory dimensions cannot authorize any assessment.
		return evidence.Coverage{}
	}
	return c
}

func receiptStatus(rc *cache.Receipt, dim evidence.Dimension) evidence.Status {
	status := evidence.StatusNotRequested
	found := false
	for _, dr := range rc.Dimensions {
		if dr.Dimension != dim {
			continue
		}
		if found {
			return evidence.StatusNotRequested
		}
		found, status = true, DimensionStatus(dr)
	}
	return status
}

// DimensionStatus limits a receipt to evidence admitted for this round.
// Command outcomes take precedence over a contradictory success summary.
func DimensionStatus(dr cache.DimensionReceipt) evidence.Status {
	if DimensionConflict(dr) || !dr.Status.Valid() {
		return evidence.StatusNotRequested
	}
	// SummarizeCommands reports unavailable when every command timed out.
	// Preserve the interruption without admitting any carried measurement.
	if dr.Source == cache.SourceUnavailable && dr.Status == evidence.StatusFailed {
		return evidence.StatusFailed
	}
	if !sampled(dr.Source) {
		return evidence.StatusNotRequested
	}
	status := dr.Status
	for _, cmd := range dr.Commands {
		switch {
		case cmd.Source == cache.SourceUnavailable:
			status = evidence.Worse(status, evidence.StatusPartial)
		case !sampled(cmd.Source):
			return evidence.StatusNotRequested
		case cmd.Failure != "":
			status = evidence.Worse(status, evidence.StatusPartial)
		}
	}
	return status
}

func sampled(source cache.Source) bool {
	return source == cache.SourceCollected || source == cache.SourceReused || source == ""
}
