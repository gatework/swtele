package corpus_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors"
)

type versionRecord struct {
	Platform, Command, Status, Output, Metadata, SHA256 string
	Version                                             string    `json:"software_version"`
	At                                                  time.Time `json:"recorded_at"`
	Bytes                                               int
}

// TestPrivateVersionIndex replays original responses and reports aggregate counts only.
func TestPrivateVersionIndex(t *testing.T) {
	path := os.Getenv("SWTELE_VERSION_INDEX")
	if path == "" {
		t.Skip("SWTELE_VERSION_INDEX not set")
	}
	var index struct{ Devices []versionRecord }
	body, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(body, &index) != nil {
		t.Fatal("unreadable version index")
	}
	var captured, unavailable, mismatches int
	for _, row := range index.Devices {
		if row.Status != "captured" {
			unavailable++
			continue
		}
		captured++
		if !row.matches(t.Context(), filepath.Dir(path)) {
			mismatches++
		}
	}
	t.Logf("captured=%d unavailable=%d mismatches=%d", captured, unavailable, mismatches)
	if captured == 0 || mismatches > 0 {
		t.Fail()
	}
}

func (r versionRecord) matches(ctx context.Context, root string) bool {
	commands := vendors.CommandsFor(r.Platform, []evidence.Dimension{swtele.DimVersion}, false)
	if !slices.Equal(commands, []string{r.Command}) || r.At.IsZero() || r.Version == "" {
		return false
	}
	sc, err := snapshot.ReadSidecar(ctx, filepath.Join(root, r.Metadata))
	if err != nil || !sc.Success || sc.Command != r.Command || sc.Bytes != r.Bytes || sc.SHA256 != r.SHA256 || !sc.RecordedAt.Equal(r.At) {
		return false
	}
	raw, err := os.ReadFile(filepath.Join(root, r.Output))
	if err != nil || len(raw) != r.Bytes {
		return false
	}
	out := capture.Output{Command: sc.Command, Raw: string(raw), RecordedAt: sc.RecordedAt, Prompt: sc.PromptAfter,
		RecordedPrompts: &capture.Prompts{Before: sc.PromptBefore, After: sc.PromptAfter}}
	if string(out.Digest()) != r.SHA256 {
		return false
	}
	c := capture.Capture{Outputs: []capture.Output{out}}
	d, err := vendors.Decode(ctx, device.Device{Platform: r.Platform}, c, vendors.Options{})
	if err != nil || !d.Coverage.Complete(swtele.DimVersion) || !d.System.Uptime.OK || !d.CollectedAt(swtele.DimVersion).Equal(r.At) {
		return false
	}
	want := r.Version
	if platform, _ := vendors.Resolve(r.Platform, c); platform == vendors.Comware {
		want = strings.Replace(want, ", Release ", " ", 1)
	}
	return d.RunningVersion() == want
}
