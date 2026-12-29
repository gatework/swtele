package ledger

import (
	"slices"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/swtele"
)

// Round describes which hosts and dimensions this batch itself observed.
type Round struct {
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
	h := d.Identity.Mgmt.String()
	if r.HostGap(h) != "" {
		return evidence.StatusNotRequested
	}
	if len(r.dimensions) > 0 && !slices.Contains(r.dimensions, dim) {
		return evidence.StatusNotRequested
	}
	status := d.Coverage.Status(dim)
	if rc, ok := r.receipts[h]; ok {
		if !d.SameObservation(rc.Device) || !sampled(rc.Source) {
			return evidence.StatusNotRequested
		}
		observed := receiptStatus(rc, dim)
		if observed == evidence.StatusNotRequested {
			return observed
		}
		return evidence.Worse(status, observed)
	}
	return status
}

// Coverage restricts the model to the observations available in this round.
// Omit unrequested dimensions just as a decoder would for an absent command.
func (r Round) Coverage(d *swtele.Device) evidence.Coverage {
	host := d.Identity.Mgmt.String()
	if r.HostGap(host) != "" {
		return evidence.Coverage{}
	}
	if len(r.dimensions) == 0 && r.receipts[host] == nil {
		return d.Coverage
	}
	// With clones its backing map. Build the projection in a single pass.
	dims := d.Coverage.Dimensions()
	statuses := make(map[evidence.Dimension]evidence.Status, len(dims))
	for _, dim := range dims {
		if status := r.Status(d, dim); status != evidence.StatusNotRequested {
			statuses[dim] = status
		}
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
	if DimensionConflict(dr) || !sampled(dr.Source) || !dr.Status.Valid() {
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
