package ledger

import (
	"slices"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
)

// Configuration sources describe how the intent entered a device model.
// Whether that input was sampled this round is a separate question.
const (
	ConfigSourceNative   = "native"
	ConfigSourceSnapshot = "snapshot"
	ConfigSourceExternal = "external"
)

// A configuration is decoded from the guarded backup. It has no independent
// command or receipt. Never promote an inherited configuration during refresh.
func (r Round) configStatus(d *swtele.Device, rc *cache.Receipt) evidence.Status {
	status := d.Coverage.Status(swtele.DimConfig)
	if status == evidence.StatusNotRequested {
		return status
	}
	if rc == nil {
		if r.online || !r.includes(swtele.DimConfig) {
			return evidence.StatusNotRequested
		}
		if !status.Usable() {
			return status
		}
		c := d.Config
		if !ObservedConfig(d) || c.Source != ConfigSourceSnapshot && c.Source != ConfigSourceExternal {
			// File modification and batch generation times are only references.
			return evidence.StatusPartial
		}
		return status
	}
	if !r.includes(swtele.DimConfigBackup) || !d.SameObservation(rc.Device) || !currentSource(rc.Source) {
		return evidence.StatusNotRequested
	}
	var backup *cache.DimensionReceipt
	for i := range rc.Dimensions {
		dr := &rc.Dimensions[i]
		if dr.Dimension == swtele.DimConfigBackup {
			if backup != nil {
				return evidence.StatusNotRequested
			}
			backup = dr
		}
	}
	if backup == nil || !DimensionStatus(*backup).Complete() || !d.Coverage.Complete(swtele.DimConfigBackup) {
		return evidence.StatusNotRequested
	}
	if !status.Usable() {
		return status
	}
	if !matchesBackup(d, *backup) {
		return evidence.StatusFailed
	}
	return status
}

// ObservedConfig reports a verified observation clock on the decoded intent.
// Use Round.Status as well to exclude out-of-scope or inherited evidence.
func ObservedConfig(d *swtele.Device) bool {
	if d == nil {
		return false
	}
	c := d.Config
	return c != nil && (c.TimeBasis == "observed" || c.TimeBasis == "observation") &&
		!c.At.IsZero() && c.At.Equal(d.CollectedAt(swtele.DimConfig))
}

func currentSource(s cache.Source) bool {
	return s == cache.SourceCollected || s == cache.SourceReused
}

func matchesBackup(d *swtele.Device, dr cache.DimensionReceipt) bool {
	b := d.Backup
	if b == nil || !ObservedConfig(d) || (d.Config.Source != ConfigSourceNative && d.Config.Source != "backup") ||
		b.DeviceKey != swtele.ObservationKey(d.Identity) || !b.At.Equal(d.Config.At) ||
		b.Bytes <= 0 || !b.Digest.Valid() || !b.Procedure.Valid() {
		return false
	}
	// The receipt covers the oldest step, while the archived document is
	// timestamped at completion. Both must refer to the same ordered read.
	stored := d.Acquisition[swtele.DimConfigBackup]
	if stored.Dimension != dr.Dimension || stored.Identity != dr.Identity || !stored.Status.Complete() ||
		stored.Source != dr.Source || !stored.ObservedAt.Equal(dr.ObservedAt) ||
		!slices.Equal(stored.Commands, dr.Commands) || !dr.ObservedAt.Equal(d.CollectedAt(swtele.DimConfigBackup)) {
		return false
	}
	summary := cache.SummarizeCommands(dr.Dimension, dr.Commands)
	if !summary.Status.Complete() || summary.Source != dr.Source || !summary.ObservedAt.Equal(dr.ObservedAt) {
		return false
	}
	at := summary.ObservedAt
	for _, cmd := range dr.Commands {
		if !currentSource(cmd.Source) {
			return false
		}
		if cmd.ObservedAt.After(at) {
			at = cmd.ObservedAt
		}
	}
	return at.Equal(b.At)
}
