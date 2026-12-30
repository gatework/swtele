package cli

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/diagnosis"
)

func TestDiagnoseCompareFaultBatches(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var batches []string
	for i, crc := range []uint64{0, 40, 80, 80, 80, 0, 0} {
		d := counterSwitch(start.Add(time.Duration(i)*time.Hour), crc)
		if i == 4 {
			d.Collected[swtele.DimCounters] = start.Add(2 * time.Hour)
		}
		if i == 6 {
			d.Identity.ID = "another-device"
		}
		batches = append(batches, l.save(t, d))
	}
	for _, tc := range []struct {
		index int
		want  string
	}{
		{2, "persistent"}, {3, "recovered"}, {4, "incomplete"}, {5, "incomplete"}, {6, "target_changed"},
	} {
		var result diagnosticResult
		l.run(t, 1, &result, "diag", "edge", "--symptom", "loss", "--port", "GE1/0/1", "--compare", batches[1], "--batch", batches[tc.index])
		if result.Review == nil || result.Review.Status != tc.want || result.Review.BeforeBatch != batches[1] || result.Review.AfterBatch != batches[tc.index] {
			t.Errorf("batch %d: got %+v, want %q", tc.index, result.Review, tc.want)
		}
		if tc.index == 2 {
			if len(result.Review.Changes) != 1 {
				t.Fatalf("lost comparison evidence: %+v", result.Review)
			}
			change := result.Review.Changes[0]
			if change.Key == "" || !strings.Contains(change.BeforeDetail, "CRC +40") || !strings.Contains(change.AfterDetail, "CRC +40") {
				t.Fatalf("missing original and current deltas: %+v", change)
			}
		}
		if result.ResultStatus() != "partial" {
			t.Fatalf("missing measurements masked by individual finding recovery")
		}
	}
	for _, args := range [][]string{{"--compare", batches[0], "--collect"}, {"--compare", batches[2], "--batch", batches[1]}, {"--compare", batches[2], "--batch", batches[2]}, {"--compare", "../missing"}, {"--offset", "1", "--json"}, {"--limit", "1"}} {
		diagnosticCLI(t, l.home, 2, append([]string{"diag", "edge"}, args...)...)
	}
	latest, err := l.store.Latest(t.Context())
	if err != nil || latest != batches[len(batches)-1] {
		t.Fatal("comparison published a ledger")
	}
}

func TestDiagnosisCompareDirectLink(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var before string
	for i, oper := range []swtele.State{swtele.StateDown, swtele.StateDown, swtele.StateUp, swtele.StateUp} {
		d := counterSwitch(at.Add(time.Duration(i)*time.Hour), 0)
		p := d.Interfaces.Get("GE1/0/1")
		p.Admin, p.Oper = swtele.StateUp, oper
		if i == 3 {
			p.Admin = swtele.StateDown
		}
		batch := l.save(t, d)
		if i == 0 {
			before = batch
			continue
		}
		var got diagnosticResult
		l.run(t, 1, &got, "diag", "edge", "--port", "GE1/0/1", "--compare", before)
		if got.Review == nil || got.Review.Status != []string{"", "persistent", "recovered", "incomplete"}[i] {
			t.Fatalf("sample %d: review %+v", i, got.Review)
		}
	}
}

func TestDiagnoseComparePartialImprovement(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var before string
	for i, crc := range []uint64{0, 40, 40} {
		d := counterSwitch(at.Add(time.Duration(i)*time.Hour), crc)
		d.Interfaces.Get("GE1/0/1").Counters.Out.Discards = swtele.Some(uint64(i * 1100))
		batch := l.save(t, d)
		if i == 1 {
			before = batch
		}
	}
	var got diagnosticResult
	l.run(t, 1, &got, "diag", "edge", "--port", "GE1/0/1", "--compare", before)
	if got.Review == nil || got.Review.Status != "improved" || len(got.Review.Changes) != 2 || len(got.Actions) < 2 || got.Actions[1].Arguments["metric"] != "discards" {
		t.Fatalf("partial recovery and remaining issue lost: %+v %+v", got.Review, got.Actions)
	}
}

func TestDiagnosisPinnedPagination(t *testing.T) {
	t.Parallel()
	l, batch := diagnosticLedger(t)
	args := []string{"diag", "edge", "--port", "GE1/0/1", "--symptom", "loss", "--select", "site=east", "--json"}
	var full diagnosticResult
	l.run(t, 1, &full, args[:len(args)-1]...)
	if len(full.Actions) < 2 || full.Actions[0].Operation != "swtele.port" || full.Actions[0].Arguments["batch"] != batch || full.Impact == nil {
		t.Fatalf("missing bounded followups: %+v", full)
	}
	for _, action := range full.Actions {
		selected, _ := action.Arguments["select"].([]any)
		if len(selected) != 1 || selected[0] != "ip=192.0.2.1" {
			t.Fatalf("selector widened: %+v", action)
		}
	}
	var checks []diagnosis.CheckResult
	var issues []diagnosis.Issue
	for offset := 0; offset <= len(full.Issues)+len(full.Checks); offset += 2 {
		call := append(slices.Clone(args), "--offset", strconv.Itoa(offset), "--limit", "2")
		if offset > 0 {
			call = append(call, "--batch", batch)
		}
		raw := diagnosticCLI(t, l.home, 1, call...)
		var doc struct {
			Result    diagnosticResult
			Freshness struct{ Page pageMetadata }
		}
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			t.Fatal(err)
		}
		page := doc.Freshness.Page
		if page.Total != len(full.Issues)+len(full.Checks) || page.Offset != offset || page.Returned > 2 || page.Returned != len(doc.Result.Checks)+len(doc.Result.Issues) || doc.Result.Batch != batch || doc.Result.Summary != full.Summary {
			t.Fatalf("page %+v: %s", page, raw)
		}
		if offset == 0 {
			l.save(t, counterSwitch(full.At.Add(time.Hour), 0))
		}
		checks = append(checks, doc.Result.Checks...)
		issues = append(issues, doc.Result.Issues...)
	}
	if !slices.Equal(checks, full.Checks) || len(issues) != len(full.Issues) {
		t.Fatalf("inconsistent continuation: %+v %+v", checks, issues)
	}
}

func TestDiagnosisMovedMAC(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var first string
	mac := swtele.MAC{2, 0, 0, 0, 0, 1}
	for i, port := range []string{"GE1/0/1", "GE1/0/2"} {
		d := counterSwitch(at.Add(time.Duration(i)*time.Hour), 0)
		for _, dim := range []evidence.Dimension{swtele.DimMAC, swtele.DimARP, swtele.DimAggregates, swtele.DimNeighbors} {
			d.Observe(dim, evidence.StatusComplete)
			d.Collect(dim, d.Observed)
		}
		p := d.Interfaces.Ensure(port)
		p.Admin, p.Oper, p.Kind = swtele.StateUp, swtele.StateUp, swtele.KindPhysical
		d.L2.MACs = []swtele.MACEntry{{MAC: mac, VLAN: 10, Port: port, Kind: swtele.MACDynamic}}
		d.L3.ARP = []swtele.ARPEntry{{MAC: mac, VLAN: 10, IP: netip.MustParseAddr("192.0.2.10")}}
		batch := l.save(t, d)
		if i == 0 {
			first = batch
		}
	}
	var got diagnosticResult
	l.run(t, 1, &got, "diag", "192.0.2.10", "--symptom", "intermittent", "--compare", first)
	if got.Review == nil || got.Review.Status != "target_changed" || !slices.ContainsFunc(got.Hypotheses, func(h diagnosis.Hypothesis) bool { return strings.Contains(h.Cause, "迁移") }) {
		t.Fatalf("no evidence of endpoint movement: %+v %+v", got.Review, got.Hypotheses)
	}
}

func TestDiagnosisPreviewIsOptionalAndBounded(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	diagnosticInventory(t, l)
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	d := counterSwitch(at, 0)
	d.Identity.Platform, d.Identity.Site = "h3c", "east"
	batch := l.save(t, d)
	query := func(target string, args ...string) map[string]any {
		t.Helper()
		var got diagnosticResult
		l.run(t, 1, &got, append([]string{"diag", target, "--offline", "--symptom", "slow", "--limit", "2"}, args...)...)
		for _, action := range got.Actions {
			if action.Operation == "swtele.refresh" {
				t.Fatal("unexpected write action")
			}
			if action.Operation == "swtele.collect.preview" {
				return action.Arguments
			}
		}
		return nil
	}
	preview := query("edge", "--port", "GE1/0/1")
	selected, _ := preview["select"].([]any)
	dims, _ := preview["dimension"].([]any)
	if preview["native-only"] != true || len(selected) != 1 || selected[0] != "ip=192.0.2.1" || len(dims) == 0 || slices.Contains(dims, any("interfaces")) || preview["batch"] != nil {
		t.Fatalf("unsafe or absent preview %+v", preview)
	}
	if query("edge", "--batch", batch) != nil || query("192.0.2.79") != nil {
		t.Fatal("preview for unknown or historical subject")
	}
	d.Identity.ID = "replacement"
	d.Observed = at.Add(time.Hour)
	l.save(t, d)
	if query("edge") != nil {
		t.Fatal("preview for changed device")
	}
}

func TestDiagnosisCompareRetainsTransition(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var before string
	for i, oper := range []swtele.State{swtele.StateUp, swtele.StateDown, swtele.StateDown} {
		d := counterSwitch(at.Add(time.Duration(i)*time.Hour), 0)
		p := d.Interfaces.Get("GE1/0/1")
		p.Admin, p.Oper = swtele.StateUp, oper
		batch := l.save(t, d)
		if i == 1 {
			before = batch
		}
	}
	var got diagnosticResult
	l.run(t, 1, &got, "diag", "edge", "--port", "GE1/0/1", "--compare", before)
	if got.Review == nil || got.Review.Status != "persistent" || len(got.Review.Changes) != 1 || got.Review.Changes[0].Rule != "link.down" {
		t.Fatalf("lost persistent transition: %+v", got.Review)
	}
}
