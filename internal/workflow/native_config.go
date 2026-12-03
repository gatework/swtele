package workflow

import (
	"context"
	"errors"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/swtele"
)

// applyNativeBackup keeps raw configuration coverage independent of intent
// decoding. A failed current read cannot resurrect a previous backup.
func (a *App) applyNativeBackup(ctx context.Context, d *swtele.Device, n NativeBackup, load func(context.Context, evidence.Digest) (string, error)) bool {
	b := n.Backup
	if b == nil || load == nil || b.At.IsZero() || !b.Digest.Valid() || b.DeviceKey != cache.DeviceKey(d.Identity, d.Identity.Labels["view"]) {
		d.Observe(swtele.DimConfigBackup, evidence.StatusFailed, evidence.Issue{Code: "config_backup_unavailable"})
		return true
	}
	text, err := load(ctx, b.Digest)
	if err != nil || evidence.DigestString(text) != b.Digest {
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
	if err != nil || d.Config == nil {
		d.Observe(swtele.DimConfig, evidence.StatusFailed, evidence.Issue{Code: "config_unreadable"})
		return true
	}
	d.Config.TimeBasis = "observed"
	d.Collect(swtele.DimConfig, b.At)
	return false
}
