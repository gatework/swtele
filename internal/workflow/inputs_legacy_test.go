package workflow

import (
	"context"
	"encoding/json"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/failure"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors"
)

// This is the device JSON produced by v0.2.1 for the three-command capture
// below. The alarm command contributed only to the device observation time.
const legacyAlarmDevice = `{
  "identity":{"id":"192.0.2.1","mgmt":"192.0.2.1","platform":"h3c"},
  "observed":"2025-10-09T08:53:21Z",
  "coverage":{"cpu":"complete","interfaces":"complete"},
  "system":{"hostname":"sw","cpu":[{"unit":{"slot":1},"min5":50}]},
  "interfaces":[],"l2":{},"l3":{},
  "collected":{"cpu":"2025-10-09T08:53:20Z","interfaces":"2025-10-09T08:53:20Z"}
}`

type migrationDecoder struct{}

func (migrationDecoder) Decode(ctx context.Context, id device.Device, c capture.Capture) (*swtele.Device, error) {
	return vendors.Decode(ctx, id, c, vendors.Options{Location: time.UTC})
}

func (migrationDecoder) Overlay(ctx context.Context, d *swtele.Device, body string, at time.Time) error {
	return vendors.Overlay(ctx, d, body, at)
}

func TestLegacyCaptureWithNewAlarmDimension(t *testing.T) {
	t.Parallel()
	var old swtele.Device
	if err := json.Unmarshal([]byte(legacyAlarmDevice), &old); err != nil {
		t.Fatal(err)
	}
	at := old.CollectedAt(swtele.DimCPU)
	base := capture.Capture{Host: old.Identity.Mgmt, Prompt: "<sw>", Outputs: []capture.Output{
		{Command: "display cpu-usage", Raw: "Slot 1 CPU 0 CPU usage:\n      50% in last 5 minutes\n", RecordedAt: at},
		{Command: "display interface brief", Raw: "Brief information on interfaces in bridge mode:\n", RecordedAt: at},
		{Command: "display alarm", Raw: "No alarm information\n", RecordedAt: old.Observed},
	}}
	a := App{Decoder: migrationDecoder{}}
	if !a.matchesLegacy(t.Context(), &old, base) {
		t.Fatal("intact v0.2.1 capture with a newly decoded alarm table was rejected")
	}
	rejected := base
	rejected.Outputs = slices.Clone(base.Outputs)
	rejected.Outputs[2].Failure = failure.CodeRejected
	if !a.matchesLegacy(t.Context(), &old, rejected) {
		t.Fatal("a newly decoded alarm rejection changed verification of old runtime facts")
	}
	for _, change := range []func(*capture.Capture){
		func(c *capture.Capture) { c.Outputs[0].Raw = "Slot 1 CPU 0 CPU usage:\n      75% in last 5 minutes\n" },
		func(c *capture.Capture) { c.Outputs[1].Command = "unrelated command" },
		func(c *capture.Capture) { c.Outputs[1].RecordedAt = at.Add(-time.Hour) },
	} {
		candidate := base
		candidate.Outputs = slices.Clone(base.Outputs)
		change(&candidate)
		if a.matchesLegacy(t.Context(), &old, candidate) {
			t.Fatal("changed legacy facts or dimension time accepted")
		}
	}
	unknown := swtele.New(old.Identity, old.Observed)
	unknown.System.Hostname = "sw"
	empty := capture.Capture{Host: old.Identity.Mgmt, Prompt: "<sw>", Outputs: []capture.Output{{Command: "unknown", RecordedAt: old.Observed}}}
	if a.matchesLegacy(t.Context(), unknown, empty) {
		t.Fatal("identity, prompt and observation time alone accepted as legacy evidence")
	}
}

func TestLegacyChassisKeepsVersionEvidence(t *testing.T) {
	t.Parallel()
	a := App{Decoder: migrationDecoder{}}
	id := device.Device{Mgmt: netip.MustParseAddr("192.0.2.2"), Platform: "hillstone"}
	at := time.Unix(1760000000, 0).UTC()
	c := capture.Capture{Host: id.Mgmt, Prompt: "sw#", Outputs: []capture.Output{
		{Command: "show version", Raw: "Product name: SG-TEST S/N: SERIAL-A", RecordedAt: at},
	}}
	// v0.2.1 only interpreted the version command. The new chassis reply
	// feeds the same dimension and predates that historical system sample.
	old, err := a.Decoder.Decode(t.Context(), id, c)
	if err != nil {
		t.Fatal(err)
	}
	c.Outputs = append(c.Outputs, capture.Output{Command: "show chassis", Raw: "Platform: SG-TEST\nDRAM: 16 GB", RecordedAt: at.Add(-time.Hour)})
	if !a.matchesLegacy(t.Context(), old, c) {
		t.Fatal("new chassis inventory replaced the legacy system sample time")
	}
	c.Outputs[0].Raw = "Product name: SG-TEST S/N: SERIAL-B"
	if a.matchesLegacy(t.Context(), old, c) {
		t.Fatal("changed serial number accepted because the chassis reply was new")
	}
}
