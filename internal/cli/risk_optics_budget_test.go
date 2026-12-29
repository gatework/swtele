package cli

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
)

func TestOpticalLossComparisonNeedsSameBudget(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	at := time.Unix(1800000000, 0)
	var previous string
	save := func(loss float64, inventory bool, media string) string {
		t.Helper()
		at = at.Add(time.Hour)
		a, b := counterSwitch(at, 0), counterSwitch(at, 0)
		b.Identity.Name, b.Identity.Mgmt = "peer", netip.MustParseAddr("192.0.2.2")
		const port = "GE1/0/1"
		dims := []evidence.Dimension{swtele.DimOptics, swtele.DimNeighbors, swtele.DimInterfaces}
		for _, pair := range [][2]*swtele.Device{{a, b}, {b, a}} {
			d, peer := pair[0], pair[1]
			d.Neighbors = []swtele.Neighbor{{LocalPort: port, Port: port, MgmtAddr: peer.Identity.Mgmt}}
			d.Interfaces.Get(port).Optics = &swtele.Transceiver{Present: true, DOM: swtele.DOMSupported}
			for _, dim := range []evidence.Dimension{swtele.DimOptics, swtele.DimNeighbors, swtele.DimOpticsInv} {
				d.Observe(dim, evidence.StatusComplete)
				d.Collect(dim, at)
			}
		}
		a.Interfaces.Get(port).Optics.EnsureLane(1).RxPower.Value = swtele.Some(-1 - loss)
		b.Interfaces.Get(port).Optics.EnsureLane(1).TxPower.Value = swtele.Some(-1.)
		b.Interfaces.Get(port).Optics.Inventory.Type = "10G-SR"
		b.Interfaces.Get(port).Media = media
		if inventory {
			dims = append(dims, swtele.DimOpticsInv)
		}
		m := ledger.Manifest{At: at, Receipts: []cache.Receipt{
			workflow.StoredReceipt(a, cache.SourceCollected, dims),
			workflow.StoredReceipt(b, cache.SourceCollected, dims),
		}}
		published, err := l.store.Publish(t.Context(), previous, m, []*swtele.Device{a, b}, nil)
		if err != nil {
			t.Fatal(err)
		}
		previous = published.Batch
		return previous
	}
	save(5, true, "")
	missing := save(5, false, "")
	restored := save(5, true, "")
	for _, tc := range []struct{ batch, flag string }{{missing, "--resolved"}, {restored, "--new"}} {
		var stdout, stderr bytes.Buffer
		code := Run(t.Context(), []string{"risk", "--batch", tc.batch, "--rule", "optics.link_loss", tc.flag, "--json"}, Env{Home: l.home, Stdout: &stdout, Stderr: &stderr})
		var doc struct {
			Result    []assess.Finding
			Freshness queryFreshness
		}
		if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
			t.Fatal(err, stderr.String())
		}
		gaps := doc.Freshness.Gaps
		if code != ExitError || len(doc.Result) != 0 || len(gaps) != 1 || gaps[0].Reason != "missing_sample" || gaps[0].Batch != missing {
			t.Errorf("%s: code=%d findings=%d gaps=%+v", tc.flag, code, len(doc.Result), gaps)
		}
	}
	// Current media evidence independently establishes the same budget.
	var findings []assess.Finding
	l.run(t, ExitOK, &findings, "risk", "--batch", save(2, false, "10G-SR"), "--rule", "optics.link_loss", "--resolved")
	if len(findings) != 1 {
		t.Fatal("genuine improvement was not reported")
	}
}
