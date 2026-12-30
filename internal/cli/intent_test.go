package cli

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/set"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
)

func TestPortConfigDiagnosis(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	var previous, batch, key string
	for i, id := range []int{10, 20} {
		at := time.Date(2026, 1, 2, 10, i, 0, 0, time.UTC)
		d := triageSwitch(at, "192.0.2.1", "core", swtele.StateUp)
		for _, dim := range []evidence.Dimension{swtele.DimConfig, swtele.DimAggregates} {
			d.Observe(dim, evidence.StatusComplete)
			d.Collect(dim, at)
		}
		allowed := set.New(set.Range[int]{Min: id, Max: id})
		d.Interfaces.Get("GE1/0/1").Switching = &swtele.Switchport{Mode: swtele.ModeTrunk, PVID: swtele.Some(id), Allowed: &allowed}
		d.Config = &swtele.DeviceConfig{Source: ledger.ConfigSourceSnapshot, At: at, TimeBasis: "observed", Ports: map[string]*swtele.PortConfig{"GigabitEthernet1/0/1": {Mode: swtele.ModeTrunk, PVID: swtele.Some(id), Allowed: &allowed, Shutdown: swtele.Some(i == 1), Desc: "PRIVATE"}}}
		previous, batch, key = batch, l.save(t, d), swtele.ObservationKey(d.Identity)
	}
	opts := []string{"core", "--port", "GE1/0/1", "--batch", batch, "--device-key", key}
	changes := diagnosticCLI(t, l.home, 0, append(append([]string{"intent"}, opts...), "--compare", previous)...)
	drift := diagnosticCLI(t, l.home, 0, append([]string{"drift"}, opts...)...)
	if !strings.Contains(changes, "10 → 20") || !strings.Contains(changes, "新增 VLAN 20") || !strings.Contains(drift, "配置 down") || strings.Contains(changes+drift, "PRIVATE") {
		t.Fatalf("%s %s", changes, drift)
	}
	var duty workflow.DutyReport
	l.run(t, 0, &duty, "duty", "--changes", "--detail", "--batch", batch)
	if len(duty.Items) != 1 || duty.Items[0].Rule != "config.admin_state" || len(duty.Items[0].NextActions) != 2 {
		t.Fatalf("missing alarm link: %+v", duty.Items)
	}
	var diag diagnosticResult
	l.run(t, ExitError, &diag, "diag", "core", "--device", "--port", "GE1/0/1", "--batch", batch, "--compare", previous)
	if diag.Review == nil || len(diag.Review.Changes) != 1 || len(diag.Hypotheses) != 1 || diag.Hypotheses[0].Code != "port_config_drift" {
		t.Fatalf("missing drift hypothesis: %+v", diag)
	}
	if fact := diag.Review.Changes[0].ConfigChange; fact == nil || fact.Field != "admin" || fact.Before != "up" || fact.After != "down" {
		t.Fatalf("wrong associated change: %+v", fact)
	}
	for _, actions := range [][]workflow.Action{duty.Items[0].NextActions, diag.Actions} {
		for _, op := range []string{"swtele.intent", "swtele.drift"} {
			if !slices.ContainsFunc(actions, func(a workflow.Action) bool {
				return a.Operation == op && a.Arguments["device-key"] == key && a.Arguments["batch"] == batch && (op != "swtele.intent" || a.Arguments["compare"] == previous)
			}) {
				t.Fatalf("missing pinned action %s: %+v", op, actions)
			}
		}
	}
	var filtered workflow.DutyReport
	l.run(t, 0, &filtered, "duty", "--changes", "--detail", "--batch", batch, "--select", "site=west")
	if len(filtered.Items) != 1 || len(filtered.Items[0].NextActions) != 0 {
		t.Fatal("dropped original filter")
	}
	if batches, err := l.store.Batches(); err != nil || !slices.Equal(batches, []string{previous, batch}) {
		t.Fatal("read changed ledger", batches, err)
	}
}
