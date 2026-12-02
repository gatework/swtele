package workflow

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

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
		Answers      []answer
	}{Host: c.Host.String(), Prompt: c.Prompt, Answers: make([]answer, 0, len(c.Outputs))}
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

// onlineInput retains unattempted commands from the verified parent and
// replaces every attempted command, including a failed one. Normalize
// online metadata to its persisted snapshot precision before decoding.
func onlineInput(base, fresh capture.Capture) capture.Capture {
	replaced := make(map[string]bool, len(fresh.Outputs))
	for _, o := range fresh.Outputs {
		replaced[o.Command] = true
	}
	c := capture.Capture{Host: fresh.Host}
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
	for _, o := range base.Outputs {
		if !replaced[o.Command] {
			appendOutput(o, base.Prompt)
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
	for _, src := range sources {
		c, err := src.Load(ctx, old.Identity.Mgmt)
		if err != nil || c.Empty() || c.Host != old.Identity.Mgmt {
			continue
		}
		if digest != "" {
			if got, err := captureDigest(c); err == nil && got == digest {
				return c, true
			}
		} else if a.matchesLegacy(ctx, old, c) {
			return c, true
		}
	}
	return capture.Capture{}, false
}

// Before input digests existed, verify the reconstructed runtime model
// against the stored device. Config intent and fleet enrichment were
// applied after runtime decoding.
func (a *App) matchesLegacy(ctx context.Context, old *swtele.Device, c capture.Capture) bool {
	// Identity and a timestamp alone cannot establish the source of a device.
	if !observed(old, nil) || old.Observed.IsZero() || !old.Observed.Equal(c.RecordedAt()) || !matchesCommandEvidence(old, c) {
		return false
	}
	want := *old
	if old.System.ModelFrom == "neighbor" {
		want.System.Model, want.System.ModelFrom = "", ""
	}
	want.Issues = slices.DeleteFunc(slices.Clone(old.Issues), func(i evidence.Issue) bool { return i.Code == "config_unreadable" })
	left, err := json.Marshal(&want)
	if err != nil {
		return false
	}
	matches := func(d *swtele.Device) bool {
		for _, observation := range old.Acquisition {
			d.ObserveAcquisition(observation)
		}
		if old.UnverifiedPlan {
			d.MarkUnverifiedPlan()
		}
		if old.Config != nil {
			inheritConfig(d, old)
		}
		if old.Collected == nil {
			d.Collected = nil
		}
		right, err := json.Marshal(d)
		return err == nil && bytes.Equal(left, right)
	}
	current, err := a.Decoder.Decode(ctx, old.Identity, c)
	if err != nil || current == nil {
		return false
	}
	if matches(current) {
		return true
	}

	// v0.2.1 did not decode alarm tables or chassis/module inventory. A
	// newly decoded chassis reply can also supply an earlier system timestamp.
	// Project the inputs, not just the new fields, to retain the original
	// provenance of every legacy fact, coverage status, issue and timestamp.
	added := func(d *swtele.Device) bool {
		return old.Coverage.Status(swtele.DimAlarms) == evidence.StatusNotRequested && d.Coverage.Status(swtele.DimAlarms) != evidence.StatusNotRequested ||
			!old.System.InstalledMemory.OK && d.System.InstalledMemory.OK || len(old.System.Modules) == 0 && len(d.System.Modules) > 0
	}
	if !added(current) {
		return false
	}
	projected := capture.Capture{Host: c.Host, Prompt: c.Prompt}
	for _, o := range c.Outputs {
		single := capture.Capture{Host: c.Host, Prompt: c.Prompt, Outputs: []capture.Output{o}}
		d, err := a.Decoder.Decode(ctx, old.Identity, single)
		if err == nil && d != nil && len(d.Coverage.Dimensions()) == 1 && added(d) {
			continue
		}
		projected.Outputs = append(projected.Outputs, o)
	}
	if len(projected.Outputs) == 0 || len(projected.Outputs) == len(c.Outputs) {
		return false
	}
	d, err := a.Decoder.Decode(ctx, old.Identity, projected)
	if err != nil || d == nil {
		return false
	}
	// The old decoder took the device time from all output, even ignored
	// commands. Its dimension times came only from the retained replies.
	d.Observed = c.RecordedAt()
	return matches(d)
}

func matchesCommandEvidence(old *swtele.Device, c capture.Capture) bool {
	for _, observation := range old.Acquisition {
		for _, cmd := range observation.Commands {
			if cmd.Digest == "" {
				continue
			}
			out, ok := c.Output(cmd.Command)
			if !ok || out.Digest() != cmd.Digest || !out.RecordedAt.Equal(cmd.ObservedAt) {
				return false
			}
		}
	}
	return true
}
