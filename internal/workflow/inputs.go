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
		Digest evidence.Digest
	}
	input := struct {
		Host, Prompt string
		Answers      []answer
	}{Host: c.Host.String(), Prompt: c.Prompt, Answers: make([]answer, 0, len(c.Outputs))}
	for _, o := range c.Outputs {
		o.RecordedAt = o.RecordedAt.UTC()
		input.Answers = append(input.Answers, answer{o, o.Digest()})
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
		if o.Prompt == "" {
			o.Prompt = prompt
		}
		o.Prompt = strings.TrimSpace(strings.ReplaceAll(o.Prompt, "\x00", ""))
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
	// WriteDir stores the capture prompt on answers without one.
	for i := range c.Outputs {
		if c.Outputs[i].Prompt == "" {
			c.Outputs[i].Prompt = c.Prompt
		}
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
	d, err := a.Decoder.Decode(ctx, old.Identity, c)
	if err != nil {
		return false
	}
	want := *old
	if old.System.ModelFrom == "neighbor" {
		want.System.Model, want.System.ModelFrom = "", ""
	}
	if old.Config != nil {
		inheritConfig(d, old)
	}
	want.Issues = slices.DeleteFunc(slices.Clone(old.Issues), func(i evidence.Issue) bool { return i.Code == "config_unreadable" })
	if old.Collected == nil {
		d.Collected = nil
	}
	left, err1 := json.Marshal(&want)
	right, err2 := json.Marshal(d)
	return err1 == nil && err2 == nil && bytes.Equal(left, right)
}
