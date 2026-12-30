package workflow

import (
	"context"
	"errors"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
)

// applyNativeBackup keeps raw configuration coverage independent of intent
// decoding. A failed current read cannot resurrect a previous backup.
func (a *App) applyNativeBackup(ctx context.Context, d *swtele.Device, n NativeBackup, load BackupReader) bool {
	b := n.Backup
	if b == nil || n.Failure != "" || load == nil || b.At.IsZero() || b.Bytes <= 0 ||
		!b.Digest.Valid() || !b.Procedure.Valid() || b.DeviceKey != swtele.ObservationKey(d.Identity) {
		d.Observe(swtele.DimConfigBackup, evidence.StatusFailed, evidence.Issue{Code: "config_backup_unavailable"})
		return true
	}
	text, err := load(ctx, *b)
	if err != nil || len(text) != b.Bytes || evidence.DigestString(text) != b.Digest {
		d.Observe(swtele.DimConfigBackup, evidence.StatusFailed, evidence.Issue{Code: "config_backup_unreadable"})
		return true
	}
	d.Backup = b
	d.Observe(swtele.DimConfigBackup, evidence.StatusComplete)
	d.Collect(swtele.DimConfigBackup, b.At)
	err = a.Decoder.Overlay(ctx, d, text, b.At)
	if errors.Is(err, ErrUnsupported) {
		d.Observe(swtele.DimConfig, evidence.StatusUnsupported)
		return false
	}
	if err != nil || d.Config == nil || !d.Config.At.Equal(b.At) {
		d.Config = nil
		d.Observe(swtele.DimConfig, evidence.StatusFailed, evidence.Issue{Code: "config_unreadable"})
		return true
	}
	d.Config.Source, d.Config.TimeBasis = ledger.ConfigSourceNative, "observed"
	d.Collect(swtele.DimConfig, b.At)
	return !d.Coverage.Complete(swtele.DimConfig)
}
