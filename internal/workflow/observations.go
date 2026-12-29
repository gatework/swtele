package workflow

import (
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
)

// A transient view may have no manifest. Its decoder coverage is already
// limited to the live response. Published views carry an acquisition scope.
type batchObservations struct {
	round *ledger.Round
}

func observations(v *View) batchObservations {
	if v == nil {
		return batchObservations{}
	}
	m := v.Manifest
	if m.Refreshed == nil && m.SourceHosts == nil && m.Devices == nil {
		if len(m.Receipts)+len(m.Failed)+len(m.Unsupported) == 0 {
			return batchObservations{}
		}
		if v.Ledger != nil {
			for _, d := range v.Ledger.Devices() {
				m.Devices = append(m.Devices, d.Identity.Mgmt.String())
			}
		} else {
			for _, rc := range m.Receipts {
				m.Devices = append(m.Devices, rc.Device.Mgmt.String())
			}
		}
	}
	round := m.Round()
	return batchObservations{round: &round}
}

func (o batchObservations) available(d *swtele.Device) bool {
	return d != nil && (o.round == nil || o.round.HostGap(d.Identity.Mgmt.String()) == "")
}

// Preserve the stored model. Only the coverage used to run rules and record
// this round's assessment is restricted to the sampled dimensions.
func (o batchObservations) coverage(d *swtele.Device) evidence.Coverage {
	if o.round == nil {
		return d.Coverage
	}
	return o.round.Coverage(d)
}

// Check peer evidence without copying a device or changing its graph identity.
func (o batchObservations) complete(d *swtele.Device, dims ...evidence.Dimension) bool {
	if !o.available(d) {
		return false
	}
	if o.round == nil {
		return d.Coverage.Complete(dims...)
	}
	for _, dim := range dims {
		if !o.round.Status(d, dim).Complete() {
			return false
		}
	}
	return true
}
