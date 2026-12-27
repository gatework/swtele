package workflow

import (
	"context"
	"errors"
	"net/netip"
	"runtime"
	"slices"
	"sync"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
)

// Offline imports have no plan. Every attempted dimension contributes to the batch verdict.
func incompleteObservation(c evidence.Coverage) bool {
	for _, dim := range c.Dimensions() {
		if s := c.Status(dim); s == evidence.StatusPartial || s == evidence.StatusFailed {
			return true
		}
	}
	return false
}

type decoded struct {
	dev     *swtele.Device
	host    netip.Addr
	err     error
	input   evidence.Digest
	partial bool
}

func (a *App) sourceIdentity(addr netip.Addr) device.Device {
	if a.Inventory != nil {
		if d, ok := a.Inventory.ByAddr(addr); ok {
			return d
		}
	}
	return device.Device{ID: addr.String(), Mgmt: addr}
}

func (a *App) decodeSelected(ctx context.Context, src Source, cfg Configs, hosts []netip.Addr, sel device.Selector) []decoded {
	if sel.Empty() {
		return a.decodeAll(ctx, src, cfg, hosts)
	}
	wanted := make([]netip.Addr, 0, len(hosts))
	for _, h := range hosts {
		if sel.MayMatchKnown(a.sourceIdentity(h)) {
			wanted = append(wanted, h)
		}
	}
	results := a.decodeAll(ctx, src, cfg, wanted)
	return slices.DeleteFunc(results, func(r decoded) bool { return !r.dev.Matches(sel, a.sourceIdentity(r.host)) })
}

// decodeAll decodes the captures of hosts concurrently, overlaying their
// configurations when cfg is set.
func (a *App) decodeAll(ctx context.Context, src Source, cfg Configs, hosts []netip.Addr) []decoded {
	results := make([]decoded, len(hosts))
	var wg sync.WaitGroup
	sem := make(chan struct{}, runtime.GOMAXPROCS(0))
schedule:
	for n, h := range hosts {
		select {
		case <-ctx.Done():
			break schedule
		case sem <- struct{}{}:
		}
		// Cancellation and a newly released slot can become ready together.
		if ctx.Err() != nil {
			<-sem
			break
		}
		wg.Go(func() {
			defer func() { <-sem }()
			results[n] = a.decodeOne(ctx, src, cfg, h)
		})
	}
	wg.Wait()
	if ctx.Err() != nil {
		return nil
	}
	return results
}

func (a *App) decodeOne(ctx context.Context, src Source, cfg Configs, h netip.Addr) decoded {
	r := decoded{host: h}
	c, err := src.Load(ctx, h)
	if err != nil {
		r.err = err
		return r
	}
	if c.Host != h {
		r.err = ErrNoCaptures
		return r
	}
	r = a.decodeCapture(ctx, c, cfg, nil)
	if r.err == nil && !observed(r.dev, nil) {
		r.err = ErrNoCaptures
	}
	if r.err == nil {
		r.partial = r.partial || len(c.Failures()) > 0
	}
	return r
}

func (a *App) decodeCapture(ctx context.Context, c capture.Capture, cfg Configs, parent *swtele.Device) decoded {
	h := c.Host
	r := decoded{host: h}
	if c.Empty() || ledger.CaptureConflict(c) {
		r.err = ErrNoCaptures
		return r
	}
	id := device.Device{ID: h.String(), Mgmt: h}
	if parent != nil {
		id = parent.Identity
	}
	if a.Inventory != nil {
		if d, ok := a.Inventory.ByAddr(h); ok {
			id = d
		}
	}
	// Unkeyed imports use the identity admitted by their source. A capture
	// that already asserts one must never be relabelled by a later inventory.
	if c.DeviceKey != "" && c.DeviceKey != swtele.ObservationKey(id) {
		r.err = ErrNoCaptures
		return r
	}
	if r.dev, r.err = a.Decoder.Decode(ctx, id, c); r.err != nil {
		return r
	}
	if r.input, r.err = ledger.InputDigest(c); r.err != nil {
		return r
	}
	if cfg != nil {
		if err := a.overlayConfig(ctx, r.dev, cfg); err != nil {
			status, code := evidence.StatusFailed, "config_unreadable"
			if errors.Is(err, ErrUnsupported) {
				status, code = evidence.StatusUnsupported, "config_unsupported"
			}
			r.dev.Observe(swtele.DimConfig, status, evidence.Issue{Code: code})
			r.partial = true
		}
	}
	if !r.partial && parent != nil && r.dev.SameObservation(parent.Identity) {
		if r.dev.Config == nil && parent.Config != nil {
			inheritConfig(r.dev, parent)
		}
		if parent.Backup != nil {
			r.dev.Backup = parent.Backup
			r.dev.Observe(swtele.DimConfigBackup, parent.Coverage.Status(swtele.DimConfigBackup))
			r.dev.Collect(swtele.DimConfigBackup, parent.Backup.At)
			if rc, ok := parent.Acquisition[swtele.DimConfigBackup]; ok {
				r.dev.ObserveAcquisition(rc)
			}
		}
	}
	return r
}

func (a *App) overlayConfig(ctx context.Context, d *swtele.Device, cfg Configs) error {
	host := d.Identity.Mgmt
	text, at, ok, err := cfg.Config(ctx, host)
	if err != nil || !ok {
		return err
	}
	if err := a.Decoder.Overlay(ctx, d, text, at); err != nil || d.Config == nil {
		return err
	}
	if source, ok := cfg.(interface{ TimeBasis(host netip.Addr) string }); ok {
		d.Config.TimeBasis = source.TimeBasis(host)
	}
	if d.Config.TimeBasis != "file_mtime" {
		d.Collect(swtele.DimConfig, at)
	}
	return nil
}

func inheritConfig(d, parent *swtele.Device) {
	d.Config = parent.Config
	d.Observe(swtele.DimConfig, parent.Coverage.Status(swtele.DimConfig))
	d.Collect(swtele.DimConfig, parent.Collected[swtele.DimConfig])
}
