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

func TestAssessUsesEachRoundsEvidence(t *testing.T) {
	t.Parallel()
	at := time.Unix(1800000000, 0)
	id := device.Device{Mgmt: netip.MustParseAddr("192.0.2.4")}
	makeView := func(at time.Time, crc uint64) *View {
		d := swtele.New(id, at)
		for _, dim := range []evidence.Dimension{swtele.DimCPU, swtele.DimInterfaces, swtele.DimCounters, swtele.DimVersion} {
			d.Observe(dim, evidence.StatusComplete)
			d.Collect(dim, at)
		}
		d.System.CPU = []swtele.CPULoad{{Now: swtele.Some(95.0)}}
		d.System.Version = "1.0"
		i := d.Interfaces.Ensure("GE1/0/1")
		i.Kind, i.Counters.CRC = swtele.KindPhysical, swtele.Some(crc)
		m := ledger.Manifest{At: at, Devices: []string{id.Mgmt.String()}, LifecyclePolicy: []byte("rules:\n  - name: blocked\n    blocked: ['1.0']\n")}
		return publishedView(m, nil, []*swtele.Device{d})
	}
	for _, tc := range []struct {
		name      string
		dims      []evidence.Dimension
		renewed   bool
		inherited bool
	}{
		{name: "offline without receipts"},
		{name: "ordinary with receipt", dims: []evidence.Dimension{swtele.DimInterfaces}},
		{name: "limited refresh", dims: []evidence.Dimension{swtele.DimInterfaces}, renewed: true},
		{name: "inherited", renewed: true, inherited: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			prev := makeView(at, 0)
			d := prev.Ledger.ByMgmt(id.Mgmt)
			m := &prev.Manifest
			if tc.renewed {
				m.Refreshed = &ledger.Refreshed{Dims: tc.dims}
				if !tc.inherited {
					m.Refreshed.Hosts = m.Devices
				}
			} else if tc.dims != nil {
				m.Receipts = []cache.Receipt{StoredReceipt(d, cache.SourceCollected, tc.dims)}
			}
			include := !tc.inherited && tc.dims == nil
			has := func(a assess.Assessment, rule assess.RuleID) bool {
				for _, f := range a.Findings {
					if f.Rule == rule {
						return true
					}
				}
				return false
			}
			actual, err := prev.Assess(t.Context(), assess.Policy{}, nil)
			if err != nil || len(actual) != 1 {
				t.Fatal(err, len(actual))
			}
			for _, r := range actual {
				if has(r.Assessment, "health.cpu") != include || has(r.Assessment, "lifecycle.blocked") != include || has(r.Assessment, "lifecycle.unknown") {
					t.Error("risk used an unobserved CPU or software version")
				}
			}
			risks, err := archiveAssess(t.Context(), prev, assess.Policy{}, AssessmentOptions{})
			if err != nil || len(risks) != 1 {
				t.Fatal(err, len(risks))
			}
			if risks[0].Coverage.Complete(swtele.DimCPU) != include || has(risks[0].Assessment, "health.cpu") != include || (risks[0].Scope == "inherited") != tc.inherited {
				t.Errorf("archived scope %s coverage %v", risks[0].Scope, risks[0].Coverage)
			}
			next := makeView(at.Add(time.Minute), 100).WithPrevious(prev)
			result, err := next.Assess(t.Context(), assess.Policy{}, nil)
			if err != nil || len(result) != 1 {
				t.Fatal(err, len(result))
			}
			if has(result[0].Assessment, "counters.error_growth") != include {
				t.Error("counter comparison used the wrong baseline")
			}
			if !d.Coverage.Complete(swtele.DimCPU, swtele.DimCounters, swtele.DimVersion) {
				t.Error("assessment changed stored facts")
			}
		})
	}
}

func TestRiskScopeDistinguishesFailedReceiptsFromInheritance(t *testing.T) {
	t.Parallel()
	at := time.Unix(1800000000, 0)
	d := swtele.New(device.Device{Mgmt: netip.MustParseAddr("192.0.2.1"), Labels: map[string]string{"view": "red"}}, at)
	d.Observe(swtele.DimCPU, evidence.StatusComplete)
	rc := StoredReceipt(d, cache.SourceCollected, nil)
	rc.Device.Labels["view"] = "blue"
	if d.Identity.Labels["view"] != "red" {
		t.Fatal("mutating the returned receipt changed the stored device")
	}
	host := d.Identity.Mgmt.String()
	m := ledger.Manifest{Devices: []string{host}, Receipts: []cache.Receipt{rc, rc}}
	v := publishedView(m, nil, []*swtele.Device{d})
	risks, err := archiveAssess(t.Context(), v, assess.Policy{}, AssessmentOptions{})
	if err != nil || len(risks) != 1 || risks[0].Scope != "failed" || len(risks[0].Assessment.Rules) > 0 {
		t.Fatalf("conflicting receipts must leave one failed record: %+v, %v", risks, err)
	}
}
