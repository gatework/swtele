package ledger

import (
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
)

// AssetObservation retains the identity and the measured inventory at a particular batch.
// An empty component list has meaning only with its coverage and sample time.
type AssetObservation struct {
	Batch           string          `json:"batch"`
	At              time.Time       `json:"at"`
	Snapshot        string          `json:"snapshot,omitempty"`
	Device          device.Device   `json:"device"`
	Status          string          `json:"status"`
	Observed        time.Time       `json:"observed_at,omitzero"`
	SystemAt        time.Time       `json:"system_at,omitzero"`
	VersionAt       time.Time       `json:"version_at,omitzero"`
	OpticsAt        time.Time       `json:"optics_at,omitzero"`
	SystemCoverage  evidence.Status `json:"system_coverage,omitempty"`
	VersionCoverage evidence.Status `json:"version_coverage,omitempty"`
	OpticsCoverage  evidence.Status `json:"optics_coverage,omitempty"`
	Model           string          `json:"model,omitempty"`
	Version         string          `json:"version,omitempty"`
	Serial          string          `json:"serial,omitempty"`
	Optics          []AssetOptic    `json:"optics,omitempty"`
}

// AssetOptic identifies one observed pluggable unit at its port.
type AssetOptic struct {
	swtele.XcvrInventory
	Port string `json:"port"`
}

func assetRow(m Manifest, r Round, d *swtele.Device) AssetObservation {
	row := AssetObservation{Batch: m.Batch, At: m.At, Snapshot: m.SnapshotID, Device: d.Identity.Clone(),
		SystemCoverage: r.Status(d, swtele.DimSystem), OpticsCoverage: r.Status(d, swtele.DimOpticsInv),
		VersionCoverage: r.Status(d, swtele.DimVersion)}
	if row.VersionCoverage.Usable() {
		row.Version, row.VersionAt = d.RunningVersion(), d.CollectedAt(swtele.DimVersion)
	}
	if row.SystemCoverage.Usable() {
		row.SystemAt = d.CollectedAt(swtele.DimSystem)
		row.Serial = d.System.Serial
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
	if row.VersionAt.After(row.Observed) {
		row.Observed = row.VersionAt
	}
	if row.OpticsAt.After(row.Observed) {
		row.Observed = row.OpticsAt
	}
	switch {
	case !row.SystemCoverage.Usable() && !row.VersionCoverage.Usable() && !row.OpticsCoverage.Usable():
		row.Status = "unobserved"
	case slices.Contains(m.Partial, d.Identity.Mgmt.String()) || row.SystemCoverage == evidence.StatusPartial ||
		row.VersionCoverage == evidence.StatusPartial || row.OpticsCoverage == evidence.StatusPartial:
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
		if rc := round.receipts[host]; !id.Mgmt.IsValid() && rc != nil {
			id = rc.Device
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
		rows = append(rows, AssetObservation{Batch: m.Batch, At: m.At, Snapshot: m.SnapshotID, Device: id.Clone(), Status: status})
	}
	slices.SortFunc(rows, func(a, b AssetObservation) int { return a.Device.Mgmt.Compare(b.Device.Mgmt) })
	return rows
}

// AssetHistoryRows excludes inventory dimensions never requested by a probe.
// Keep attempted but failed or unsupported readings for gap analysis.
func AssetHistoryRows(m Manifest, devs []*swtele.Device, sel device.Selector) []AssetObservation {
	if scope := m.Refreshed; scope != nil && len(scope.Dims) > 0 && !slices.ContainsFunc(scope.Dims, func(dim evidence.Dimension) bool {
		return dim == swtele.DimSystem || dim == swtele.DimVersion || dim == swtele.DimOpticsInv
	}) {
		return []AssetObservation{}
	}
	return slices.DeleteFunc(AssetRows(m, devs, sel), func(row AssetObservation) bool {
		return row.Status == "unobserved" && row.VersionCoverage == evidence.StatusNotRequested &&
			row.SystemCoverage == evidence.StatusNotRequested && row.OpticsCoverage == evidence.StatusNotRequested
	})
}
