package workflow

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/gatework/netops/device"

	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/evidence"

	"github.com/gatework/swtele"
)

// captureDigest binds command order and metadata to the digest of each
// raw answer. Only the final digest is written to a batch manifest.
func captureDigest(c capture.Capture) (evidence.Digest, error) {
	type answer struct {
		capture.Output
		Digest  evidence.Digest
		Prompts *capture.Prompts `json:"recorded_prompts,omitempty"`
	}
	input := struct {
		Host, Prompt string
		DeviceKey    string `json:"device_key,omitempty"`
		Answers      []answer
	}{Host: c.Host.String(), Prompt: c.Prompt, DeviceKey: c.DeviceKey, Answers: make([]answer, 0, len(c.Outputs))}
	for _, o := range c.Outputs {
		o.RecordedAt = o.RecordedAt.UTC()
		a := answer{Output: o, Digest: o.Digest()}
		// A missing pair is stored as the output prompt on both sides.
		if p := o.RecordedPrompts; p != nil && (p.Before != o.Prompt || p.After != o.Prompt) {
			a.Prompts = p
		}
		input.Answers = append(input.Answers, a)
	}
	b, err := json.Marshal(input)
	if err != nil {
		return "", fmt.Errorf("workflow: fingerprint capture: %w", err)
	}
	return evidence.DigestOf(b), nil
}

// MatchesInput verifies the complete raw decoder input against a published batch.
func MatchesInput(c capture.Capture, digest evidence.Digest) bool {
	if !digest.Valid() {
		return false
	}
	actual, err := captureDigest(c)
	return err == nil && actual == digest
}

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
		if got, err := captureDigest(c); err == nil && got == digest {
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
		return !old.SameInventoryDevice(current)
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
