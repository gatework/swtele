package ledger

import (
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/swtele"
)

// AssetObservation retains the identity and the measured inventory at a particular batch.
// An empty component list has meaning only with its coverage and sample time.
type AssetObservation struct {
	Batch          string          `json:"batch"`
	At             time.Time       `json:"at"`
	Snapshot       string          `json:"snapshot,omitempty"`
	Device         device.Device   `json:"device"`
	Status         string          `json:"status"`
	Observed       time.Time       `json:"observed_at,omitzero"`
	SystemAt       time.Time       `json:"system_at,omitzero"`
	OpticsAt       time.Time       `json:"optics_at,omitzero"`
	SystemCoverage evidence.Status `json:"system_coverage,omitempty"`
	OpticsCoverage evidence.Status `json:"optics_coverage,omitempty"`
	Model          string          `json:"model,omitempty"`
	Version        string          `json:"version,omitempty"`
	Serial         string          `json:"serial,omitempty"`
	Optics         []AssetOptic    `json:"optics,omitempty"`
}

// AssetOptic identifies one observed pluggable unit at its port.
type AssetOptic struct {
	swtele.XcvrInventory
	Port string `json:"port"`
}

func assetRow(m Manifest, r Round, d *swtele.Device) AssetObservation {
	row := AssetObservation{Batch: m.Batch, At: m.At, Snapshot: m.SnapshotID, Device: d.Identity,
		SystemCoverage: r.Status(d, swtele.DimSystem), OpticsCoverage: r.Status(d, swtele.DimOpticsInv)}
	if row.SystemCoverage.Usable() {
		row.SystemAt = d.CollectedAt(swtele.DimSystem)
		row.Version, row.Serial = d.System.Version, d.System.Serial
		if d.System.ModelFrom != "neighbor" {
			row.Model = d.System.Model
		}
	}
	if row.OpticsCoverage.Usable() {
		row.OpticsAt = d.CollectedAt(swtele.DimOpticsInv)
		for _, port := range d.Interfaces.All() {
			if o := port.Optics; o != nil && o.Present {
				row.Optics = append(row.Optics, AssetOptic{Port: port.Name, XcvrInventory: o.Inventory})
			}
		}
	}
	row.Observed = row.SystemAt
	if row.OpticsAt.After(row.Observed) {
		row.Observed = row.OpticsAt
	}
	switch {
	case !row.SystemCoverage.Usable() && !row.OpticsCoverage.Usable():
		row.Status = "unobserved"
	case slices.Contains(m.Partial, d.Identity.Mgmt.String()) || row.SystemCoverage == evidence.StatusPartial || row.OpticsCoverage == evidence.StatusPartial:
		row.Status = "partial"
	default:
		row.Status = "observed"
	}
	return row
}

// AssetRows includes failed members, and skips inherited observations from older rounds.
func AssetRows(m Manifest, devs []*swtele.Device, sel device.Selector) []AssetObservation {
	rows := []AssetObservation{}
	round := m.Round()
	for _, d := range devs {
		if sel.Match(d.Identity) && round.HostGap(d.Identity.Mgmt.String()) == "" {
			rows = append(rows, assetRow(m, round, d))
		}
	}
	for host, reason := range round.failures {
		id := m.Unavailable[host]
		if !id.Mgmt.IsValid() {
			id = round.receipts[host].Device
		}
		if !id.Mgmt.IsValid() {
			id = m.Index[host].Identity
		}
		if !id.Mgmt.IsValid() {
			ip, err := netip.ParseAddr(host)
			if err != nil {
				continue
			}
			id = device.Device{Mgmt: ip}.Normalize()
		}
		if !sel.Match(id) {
			continue
		}
		status := "failed"
		if reason == "unsupported" || slices.Contains(m.Unsupported, host) {
			status = "unsupported"
		}
		rows = append(rows, AssetObservation{Batch: m.Batch, At: m.At, Snapshot: m.SnapshotID, Device: id, Status: status})
	}
	slices.SortFunc(rows, func(a, b AssetObservation) int { return a.Device.Mgmt.Compare(b.Device.Mgmt) })
	return rows
}
