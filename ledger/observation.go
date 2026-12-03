package ledger

import (
	"slices"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/swtele"
)

// Round describes which hosts and dimensions this batch itself observed.
type Round struct {
	hosts      map[string]bool
	failures   map[string]string
	dimensions []evidence.Dimension
	receipts   map[string]cache.Receipt
}

// Round indexes the coverage of this acquisition independently of inherited devices.
func (m Manifest) Round() Round {
	r := Round{hosts: map[string]bool{}, failures: map[string]string{}, receipts: map[string]cache.Receipt{}}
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
	for _, rc := range m.Receipts {
		h := rc.Device.Mgmt.String()
		r.receipts[h] = rc
		if rc.Failure == failure.CodeUnsupported {
			r.failures[h] = "unsupported"
		} else if !rc.Stored && r.failures[h] == "" {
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
		for _, dr := range rc.Dimensions {
			if dr.Dimension == dim {
				return evidence.Worse(status, dr.Status)
			}
		}
		return evidence.StatusNotRequested
	}
	return status
}
