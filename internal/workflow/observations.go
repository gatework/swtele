package workflow

import (
	"net/netip"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
)

// An inherited device may still have a complete model after this round failed.
type batchObservations struct {
	unavailable map[string]bool
	receipts    map[netip.Addr]*cache.Receipt
}

func observations(v *View) batchObservations {
	if v == nil {
		return batchObservations{}
	}
	m := v.Manifest
	o := batchObservations{unavailable: make(map[string]bool), receipts: receiptIndex(m.Receipts)}
	for _, h := range m.Failed {
		o.unavailable[h] = true
	}
	if m.Refreshed != nil {
		for _, h := range m.Refreshed.Failed {
			o.unavailable[h] = true
		}
	}
	for _, rc := range m.Receipts {
		if ledger.IdentityConflict(rc) || rc.Source == cache.SourceUnavailable {
			o.unavailable[rc.Device.Mgmt.String()] = true
		}
	}
	return o
}

func (o batchObservations) coverage(d *swtele.Device) evidence.Coverage {
	c := d.Coverage
	if rc := o.receipts[d.Identity.Mgmt]; rc != nil {
		if !receiptMatches(rc, d) {
			return evidence.Coverage{}
		}
		for _, dim := range rc.Dimensions {
			status := ledger.DimensionStatus(dim)
			if status == evidence.StatusNotRequested {
				c = c.With(dim.Dimension, evidence.StatusNotRequested)
				continue
			}
			old := c.Status(dim.Dimension)
			if merged := evidence.Worse(old, status); merged != old {
				c = c.With(dim.Dimension, merged)
			}
		}
	}
	return c
}

// complete also consults this batch's receipt when checking another device on a link.
func (o batchObservations) complete(d *swtele.Device, dims ...evidence.Dimension) bool {
	return !o.unavailable[d.Identity.Mgmt.String()] && o.coverage(d).Complete(dims...)
}
