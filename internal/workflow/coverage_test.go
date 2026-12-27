package workflow

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
)

func TestProjectionRespectsRound(t *testing.T) {
	t.Parallel()
	d := swtele.New(device.Device{Mgmt: netip.MustParseAddr("192.0.2.1")}, time.Unix(1, 0))
	for _, dim := range []evidence.Dimension{swtele.DimCPU, swtele.DimMemory, swtele.DimAlarms} {
		d.Observe(dim, evidence.StatusComplete)
	}
	m := ledger.Manifest{Refreshed: &ledger.Refreshed{Hosts: []string{d.Identity.Mgmt.String()}}, Receipts: []cache.Receipt{{Device: d.Identity, Stored: true, Dimensions: []cache.DimensionReceipt{
		{Dimension: swtele.DimCPU, Status: evidence.StatusComplete, Source: cache.SourceReused},
		{Dimension: swtele.DimMemory, Status: evidence.StatusComplete, Source: cache.SourceFallback},
	}}}}
	v := &View{Manifest: m, Ledger: ledger.New("test", d.Observed, []*swtele.Device{d})}
	risks, err := archiveAssess(t.Context(), v, assess.Policy{}, AssessmentOptions{})
	if err != nil || len(risks) != 1 {
		t.Fatal(err, len(risks))
	}
	c := risks[0].Coverage
	if !c.Complete(swtele.DimCPU) || c.Complete(swtele.DimMemory) || c.Complete(swtele.DimAlarms) {
		t.Fatal(c)
	}
	skipped := 0
	for _, o := range risks[0].Assessment.Rules {
		switch o.Rule {
		case "routing.peer_down", "routing.peer_recent", "routing.peer_lost":
			if o.State != assess.RuleSkipped {
				t.Fatal(o)
			}
			skipped++
		}
	}
	if skipped != 3 {
		t.Fatal(skipped)
	}
}

func TestImportVerdict(t *testing.T) {
	t.Parallel()
	for _, status := range []evidence.Status{evidence.StatusNotRequested, evidence.StatusUnsupported, evidence.StatusFailed, evidence.StatusPartial, evidence.StatusComplete} {
		var c evidence.Coverage
		c = c.With(swtele.DimARP, evidence.StatusComplete).With(swtele.DimNeighbors, status)
		if incompleteObservation(c) != (status == evidence.StatusFailed || status == evidence.StatusPartial) {
			t.Fatal(status)
		}
	}
}
