package bootstrap

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/budget"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/swtele/internal/workflow"
)

type identitySession struct {
	ops.Session
	response capture.Capture
}

func (s identitySession) Collect(context.Context, []string, *budget.Budget) (capture.Capture, error) {
	return s.response, nil
}

func (s identitySession) ConfigCapture(context.Context) (string, capture.Capture, error) {
	return "sysname unit\nreturn", s.response, nil
}

func TestNativeCommandIdentity(t *testing.T) {
	t.Parallel()
	d := device.Device{ID: "leaf", Mgmt: netip.MustParseAddr("192.0.2.10"), Platform: "h3c"}
	const cached, live = "display cpu-usage", "display version"
	for _, tc := range []struct {
		name    string
		host    netip.Addr
		key     string
		command string
	}{
		{"different device", netip.MustParseAddr("192.0.2.11"), "", live},
		{"different view", d.Mgmt, cache.DeviceKey(d, "other"), live},
		{"overwrites reused answer", d.Mgmt, "", cached},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			reply := capture.Capture{Host: tc.host, DeviceKey: tc.key, Outputs: []capture.Output{{Command: tc.command, Raw: "untrusted", RecordedAt: time.Now()}}}
			s := nativeSession{d: d, state: &nativeDevice{}, Session: identitySession{response: reply},
				available: map[string]capture.Output{cached: {Command: cached, Raw: "verified", RecordedAt: time.Now()}},
			}
			raw, err := s.collectCommands(t.Context(), []string{cached, live})
			if failure.Primary(err) != failure.CodeProtocol || len(raw.Outputs) != 1 || raw.Outputs[0].Raw != "verified" || s.available[cached].Raw != "verified" {
				t.Fatalf("untrusted command admitted or cached evidence lost: count=%d code=%s", len(raw.Outputs), failure.Primary(err))
			}
		})
	}
}

func TestNativeConfigurationIdentity(t *testing.T) {
	t.Parallel()
	d := device.Device{ID: "leaf", Mgmt: netip.MustParseAddr("192.0.2.10"), Platform: "h3c"}
	archive, err := openNativeConfigArchive(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const command = "display current-configuration"
	raw := capture.Capture{Host: d.Mgmt, DeviceKey: cache.DeviceKey(d, "other"), Outputs: []capture.Output{
		{Command: command, Raw: "sysname unit\nreturn", RecordedAt: time.Now()},
	}}
	s := nativeSession{d: d, Session: identitySession{response: raw}, state: &nativeDevice{profile: &platformPlan{config: []string{command}}},
		round: &nativeRound{archive: archive, events: workflow.CollectionEvents{Observe: func(capture.Capture) error { return nil }}},
	}
	text, err := s.configuration(t.Context())
	if failure.Primary(err) != failure.CodeProtocol || text != "" || s.state.backup.Backup != nil || !s.state.configRaw.Empty() || len(s.state.configCommands) != 0 {
		t.Fatalf("conflicting configuration reached archive or evidence: code=%s", failure.Primary(err))
	}
}
