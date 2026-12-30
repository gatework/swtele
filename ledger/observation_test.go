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

func TestRoundModelAndMetricCoverageAgree(t *testing.T) {
	t.Parallel()
	host := "192.0.2.7"
	d := swtele.New(device.Device{ID: "leaf", Mgmt: netip.MustParseAddr(host)}, time.Unix(1, 0))
	d.Observe(swtele.DimCounters, evidence.StatusComplete)
	d.Observe(swtele.DimCPU, evidence.StatusComplete)
	d.Observe(swtele.DimMemory, evidence.StatusComplete)
	key := swtele.ObservationKey(d.Identity)
	r := cache.Receipt{Device: d.Identity, Source: cache.SourceCollected, Dimensions: []cache.DimensionReceipt{
		{Dimension: swtele.DimCounters, Status: evidence.StatusComplete, Source: cache.SourceReused},
		{Dimension: swtele.DimCPU, Status: evidence.StatusComplete, Source: cache.SourceFallback},
		{Dimension: swtele.DimOptics, Status: evidence.StatusFailed, Source: cache.SourceCollected},
		cache.SummarizeCommands(swtele.DimRates, []cache.CommandReceipt{{Command: "show rates", Source: cache.SourceUnavailable, Failure: failure.CodeTimeout}}),
		cache.SummarizeCommands(swtele.DimInterfaces, nil),
		{Dimension: swtele.DimMemory, Status: evidence.StatusPartial, Source: cache.SourceCollected},
		{Dimension: swtele.DimMemory, Status: evidence.StatusComplete, Source: cache.SourceCollected},
		{Dimension: swtele.DimMemory, Status: evidence.StatusComplete, Source: cache.SourceCollected},
	}}
	m := ledger.Manifest{Devices: []string{host}, Receipts: []cache.Receipt{r}}
	round := m.Round()
	full, compact := round.Coverage(d), round.SampleCoverage(host, key, d.Coverage)
	for dim, want := range map[evidence.Dimension]evidence.Status{
		swtele.DimCounters:   evidence.StatusComplete,
		swtele.DimCPU:        evidence.StatusNotRequested,
		swtele.DimOptics:     evidence.StatusFailed,
		swtele.DimMemory:     evidence.StatusNotRequested,
		swtele.DimRates:      evidence.StatusFailed,
		swtele.DimInterfaces: evidence.StatusNotRequested,
	} {
		if round.Status(d, dim) != want || full.Status(dim) != want || compact.Status(dim) != want {
			t.Errorf("%s: single %s, model %s, compact %s, want %s", dim, round.Status(d, dim), full.Status(dim), compact.Status(dim), want)
		}
	}
	if got := round.SampleCoverage(host, "different generation", d.Coverage); len(got.Dimensions()) != 0 {
		t.Fatalf("mismatched receipt admitted: %v", got)
	}
}
