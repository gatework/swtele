package cli

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/lifecycle"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/check"
	"github.com/gatework/swtele/history"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/topology"
)

func TestRiskResolvedNeedsObservedDuplex(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	at := time.Unix(1800000000, 0)
	for _, duplex := range []swtele.Duplex{swtele.DuplexHalf, swtele.DuplexUnknown, swtele.DuplexHalf, swtele.DuplexFull} {
		d := counterSwitch(at, 0)
		d.Interfaces.Get("GE1/0/1").Duplex = duplex
		batch := l.save(t, d)
		at = at.Add(time.Hour)
		if duplex == swtele.DuplexHalf {
			continue
		}
		want, count := ExitOK, 1
		if duplex == swtele.DuplexUnknown {
			want, count = ExitError, 0
		}
		var fs []assess.Finding
		l.run(t, want, &fs, "risk", "--batch", batch, "--rule", "link.half_duplex", "--resolved")
		if len(fs) != count {
			t.Fatalf("duplex %s: %+v", duplex, fs)
		}
	}
}

func TestRiskReportedSkippedRule(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	l.save(t, counterSwitch(time.Unix(1800000000, 0), 0))
	var out, diag bytes.Buffer
	code := Run(t.Context(), []string{"risk", "--rule", "health.cpu", "--json"}, Env{Home: l.home, Stdout: &out, Stderr: &diag})
	var doc struct {
		Status    string
		Freshness queryFreshness
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || code != ExitError || doc.Status != "partial" {
		t.Fatalf("exit=%d, %v: %s %s", code, err, &out, &diag)
	}
	c := doc.Freshness.Assessment
	if c == nil || c.Skipped != 1 || c.Failed != 0 || len(c.Reasons) != 1 || c.Reasons[0].Reason != assess.ReasonInsufficientEvidence || c.Reasons[0].Rule != "health.cpu" {
		t.Fatalf("coverage %+v", c)
	}
}

func TestRiskFailureIsDistinctFromMissingEvidence(t *testing.T) {
	t.Parallel()
	a := app{json: true, freshness: &queryFreshness{}}
	d := counterSwitch(time.Unix(1, 0), 0)
	res := []workflow.DeviceAssessment{{Target: &check.Target{Device: d}, Assessment: assess.Assessment{Rules: []assess.RuleOutcome{
		{Rule: "health.cpu", State: assess.RuleSkipped, Reason: assess.ReasonInsufficientEvidence, Missing: []evidence.Dimension{swtele.DimCPU}},
		{Rule: "counters.error_growth", State: assess.RuleFailed, Reason: assess.ReasonPanic},
	}}}}
	if err := a.assessmentCoverage(&cobra.Command{}, res, &riskFilters{}); err != nil {
		t.Fatal(err)
	}
	c := a.freshness.Assessment
	if a.readErr == nil || c == nil || c.Devices != 1 || c.Skipped != 1 || c.Failed != 1 || len(c.Reasons) != 2 || c.Reasons[0].Reason != assess.ReasonPanic || c.Reasons[1].Reason != assess.ReasonInsufficientEvidence {
		t.Fatalf("coverage %+v, err=%v", c, a.readErr)
	}
}

func TestRiskUsesBatchPolicies(t *testing.T) {
	t.Parallel()
	at := time.Unix(1800000000, 0)
	d := cpuSwitch(at, "192.0.2.1", "edge", 99)
	d.System.Version = "1.0"
	d.Collect(swtele.DimVersion, at)
	d.Observe(swtele.DimVersion, evidence.StatusComplete)
	l := ledger.New("frozen", at, []*swtele.Device{d})
	v := &workflow.View{Ledger: l, Graph: topology.Build(l)}
	v.Manifest.AssessPolicy = json.RawMessage(`{"only_enabled":true}`)
	raw := []byte("rules:\n  - name: blocked\n    blocked: ['1.0']\n")
	v.Manifest.LifecyclePolicy = raw
	got, err := v.Assess(t.Context(), assess.Policy{}, nil)
	if err != nil || len(got) != 1 || len(got[0].Assessment.Findings) != 1 || got[0].Assessment.Findings[0].Rule != "lifecycle.blocked" {
		t.Fatalf("batch policies ignored: %+v %v", got, err)
	}
	current, err := lifecycle.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	v.Manifest.LifecyclePolicy = []byte{}
	got, err = v.AssessWith(t.Context(), assess.Policy{}, nil, workflow.AssessmentOptions{Lifecycle: &current})
	if err != nil || len(got) != 1 || len(got[0].Assessment.Findings) != 0 {
		t.Fatalf("disabled policy replaced: %+v %v", got, err)
	}
	v.Manifest.LifecyclePolicy = []byte("invalid: true")
	if _, err := v.Assess(t.Context(), assess.Policy{}, nil); err == nil {
		t.Fatal("malformed batch lifecycle policy accepted")
	}
	v.Manifest.LifecyclePolicy = nil
	v.Manifest.AssessPolicy = json.RawMessage(`{"unknown": true}`)
	if _, err := v.Assess(t.Context(), assess.Policy{}, nil); err == nil {
		t.Fatal("malformed assessment policy accepted")
	}
}

func TestRiskBackfillHonorsReceiptScope(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	at := time.Now().UTC().Add(-time.Hour)
	d := cpuSwitch(at, "192.0.2.1", "edge", 98)
	d.Collect(swtele.DimCPU, at)
	d.Observe(swtele.DimSystem, evidence.StatusComplete)
	d.Collect(swtele.DimSystem, at)
	r := workflow.StoredReceipt(d, cache.SourceCollected, []evidence.Dimension{swtele.DimSystem})
	m, err := l.store.Publish(t.Context(), "", ledger.Manifest{At: at, Receipts: []cache.Receipt{r}}, []*swtele.Device{d}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var findings []assess.Finding
	l.run(t, ExitError, &findings, "risk", "--rule", "health.cpu", "--batch", m.Batch)
	if len(findings) != 0 {
		t.Error("unrequested CPU generated a finding")
	}
	for range 2 {
		l.run(t, 0, &history.BackfillResult{}, "ledger", "backfill")
		var rows []history.Risk
		l.run(t, 0, &rows, "risk", "history", "--batch", m.Batch)
		if len(rows) != 1 || rows[0].Coverage.Status(swtele.DimCPU) != evidence.StatusNotRequested || !rows[0].Coverage.Complete(swtele.DimSystem) || len(rows[0].Assessment.Findings) != 0 {
			t.Fatalf("unexpected projected coverage or findings: %d rows", len(rows))
		}
	}
}

func TestExplicitRiskRequiresCurrentDevice(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	at := time.Unix(1800000000, 0)
	a := cpuSwitch(at, "192.0.2.1", "core", 10)
	b := cpuSwitch(at, "192.0.2.2", "edge", 98)
	b.Observe(swtele.DimStack, evidence.StatusComplete)
	parent := l.save(t, a, b)
	m, err := l.store.SaveDerived(t.Context(), ledger.Manifest{Batch: parent}, at.Add(time.Hour), []*swtele.Device{a}, []evidence.Dimension{swtele.DimCPU})
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range []string{"health.cpu", "stack.mad_"} {
		var findings []assess.Finding
		l.run(t, ExitError, &findings, "risk", "192.0.2.2", "--batch", m.Batch, "--rule", rule)
		if len(findings) != 0 {
			t.Errorf("%s used inherited evidence", rule)
		}
	}
	var findings []assess.Finding
	l.run(t, ExitOK, &findings, "risk", "192.0.2.1", "--batch", m.Batch, "--rule", "health.cpu")
}
