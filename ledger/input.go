package ledger

import (
	"encoding/json"
	"fmt"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"
)

// InputDigest binds command order and metadata to the digest of each
// raw answer. Only the final digest is written to a batch manifest.
func InputDigest(c capture.Capture) (evidence.Digest, error) {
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
		return "", fmt.Errorf("ledger: fingerprint capture: %w", err)
	}
	return evidence.DigestOf(b), nil
}

// MatchesInput verifies the complete raw decoder input against a published batch.
func MatchesInput(c capture.Capture, digest evidence.Digest) bool {
	if !digest.Valid() {
		return false
	}
	actual, err := InputDigest(c)
	return err == nil && actual == digest
}
