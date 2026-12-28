package ledger_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
)

func TestRoundScopesCommandFailure(t *testing.T) {
	t.Parallel()
	d := swtele.New(device.Device{ID: "leaf", Platform: "h3c", Mgmt: netip.MustParseAddr("192.0.2.1")}, time.Now())
	d.Coverage = d.Coverage.With(swtele.DimCPU, evidence.StatusComplete)
	for _, tc := range []struct {
		name            string
		member, command failure.Code
		gap             string
	}{
		{"member drift", failure.CodeDrifted, "", "identity_mismatch"},
		{"command drift", "", failure.CodeDrifted, "identity_mismatch"},
		{"command timeout", "", failure.CodeTimeout, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if tc.command != "" {
				raw := capture.Capture{Outputs: []capture.Output{{Failure: tc.command}}}
				if ledger.CaptureConflict(raw) != (tc.gap != "") {
					t.Fatalf("capture disagrees with %s", tc.command)
				}
			}
			r := cache.Receipt{Device: d.Identity, Source: cache.SourceCollected, Failure: tc.member, Dimensions: []cache.DimensionReceipt{
				{Dimension: swtele.DimCPU, Status: evidence.StatusComplete, Source: cache.SourceCollected},
				{Dimension: swtele.DimMemory, Status: evidence.StatusFailed, Commands: []cache.CommandReceipt{{Failure: tc.command}}},
			}}
			host := d.Identity.Mgmt.String()
			round := ledger.Manifest{Devices: []string{host}, Receipts: []cache.Receipt{r}}.Round()
			gap, status := round.HostGap(host), round.Status(d, swtele.DimCPU)
			if gap != tc.gap || status.Complete() != (tc.gap == "") {
				t.Fatalf("gap=%q status=%v", gap, status)
			}
		})
	}
}
