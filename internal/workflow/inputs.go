package workflow

import (
	"cmp"
	"context"
	"strings"
	"time"

	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
)

// onlineInput retains unattempted commands from the verified parent and
// replaces every attempted command, including a failed one. Normalize
// online metadata to its persisted snapshot precision before decoding.
func onlineInput(base, fresh capture.Capture) capture.Capture {
	if base.DeviceKey != "" && fresh.DeviceKey != "" && base.DeviceKey != fresh.DeviceKey {
		base = capture.Capture{}
	}
	c := capture.Capture{Host: fresh.Host, DeviceKey: fresh.DeviceKey, Outputs: make([]capture.Output, 0, len(base.Outputs)+len(fresh.Outputs))}
	appendOutput := func(o capture.Output, prompt string) {
		if o.RecordedPrompts == nil {
			if o.Prompt != "" {
				prompt = o.Prompt
			}
			o.RecordedPrompts = &capture.Prompts{Before: prompt, After: prompt}
		}
		o.Prompt = strings.TrimSpace(strings.ReplaceAll(o.RecordedPrompts.After, "\x00", ""))
		o.Duration = o.Duration.Truncate(time.Millisecond)
		o.RecordedAt = o.RecordedAt.UTC()
		if o.Prompt != "" {
			c.Prompt = o.Prompt
		}
		c.Outputs = append(c.Outputs, o)
	}
	if len(base.Outputs) != 0 {
		replaced := make(map[string]bool, len(fresh.Outputs))
		for _, o := range fresh.Outputs {
			replaced[o.Command] = true
		}
		for _, o := range base.Outputs {
			if !replaced[o.Command] {
				appendOutput(o, base.Prompt)
			}
		}
	}
	for _, o := range fresh.Outputs {
		appendOutput(o, fresh.Prompt)
	}
	return c
}

func (a *App) parentSources(name string, cache Source) []Source {
	sources := []Source{cache}
	if name != "" && name != cache.Name() && a.OpenSource != nil {
		if src, err := a.OpenSource(name); err == nil {
			sources = append(sources, src)
		}
	}
	return sources
}

// parentInput accepts only a source verified against this device in the
// selected parent. A rolling cache for a different batch is not a seed.
func (a *App) parentInput(ctx context.Context, old *swtele.Device, digest evidence.Digest, sources []Source) (capture.Capture, bool) {
	if digest == "" {
		return capture.Capture{}, false
	}
	for _, src := range sources {
		c, err := src.Load(ctx, old.Identity.Mgmt)
		if err != nil || c.Empty() || c.Host != old.Identity.Mgmt {
			continue
		}
		if ledger.MatchesInput(c, digest) {
			return c, true
		}
	}
	return capture.Capture{}, false
}

// superseded distinguishes a retired or reassigned member from an unmanaged snapshot device.
func (a *App) superseded(old *swtele.Device) bool {
	if old == nil || a.Inventory == nil {
		return false
	}
	if current, ok := a.Inventory.ByAddr(old.Identity.Mgmt); ok {
		return !old.SameObservation(current)
	}
	if a.ManagedAddresses[old.Identity.Mgmt] {
		return true
	}
	if ids, ok := a.Inventory.(interface {
		Lookup(id string) (device.Device, bool)
	}); ok {
		moved, found := ids.Lookup(cmp.Or(old.Identity.ID, old.Identity.Mgmt.String()))
		return found && moved.Mgmt != old.Identity.Mgmt
	}
	return false
}
