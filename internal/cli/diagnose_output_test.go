package cli

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestDiagnosticActionIndexesAcrossPages(t *testing.T) {
	t.Parallel()
	l, batch := diagnosticLedger(t)
	args := []string{"diag", "edge", "--port", "GE1/0/1", "--symptom", "loss", "--batch", batch, "--limit", "1"}
	var first, next diagnosticResult
	l.run(t, 1, &first, args...)
	l.run(t, 1, &next, append(slices.Clone(args), "--offset", "1")...)
	if len(first.Issues) != 1 || len(next.Issues) != 0 || len(first.Hypotheses) != 1 || !reflect.DeepEqual(first.Hypotheses, next.Hypotheses) ||
		!reflect.DeepEqual(first.Actions, next.Actions) {
		t.Fatalf("verification references changed on continuation: %+v %+v", first.Hypotheses, next.Hypotheses)
	}
	h := next.Hypotheses[0]
	if h.SupportRef.IssueKey == "" || h.SupportRef.IssueKey != first.Issues[0].Key || !slices.Equal(h.SupportRef.Metrics, []string{"crc"}) {
		t.Fatalf("missing link to original observation: %+v", h.SupportRef)
	}
	var seen bool
	for _, index := range h.ActionIndexes {
		if index < 0 || index >= len(next.Actions) {
			t.Fatalf("invalid index %d for %v", index, next.Actions)
		}
		a := next.Actions[index]
		if a.Arguments["batch"] != batch || a.Arguments["port"] != h.SupportRef.Port {
			t.Fatal(a)
		}
		if a.Operation != "swtele.measurement" {
			continue
		}
		seen = true
		key, _ := a.Arguments["device-key"].(string)
		before, _ := a.Arguments["compare"].(string)
		if key == "" || before == "" || before == batch || a.Arguments["metric"] != "crc" || a.Arguments["target"] != "192.0.2.1" {
			t.Fatalf("unbound measurement: %v", a)
		}
		words := strings.Fields(next.Commands[index])
		if !slices.Contains(words, key) || !slices.Contains(words, before) {
			t.Fatalf("incomplete CLI follow-up: %v", words)
		}
		data := diagnosticCLI(t, l.home, 0, words[1:]...)
		if !strings.Contains(data, "增长 31") {
			t.Fatalf("lost measured counter: %q", data)
		}
	}
	if !seen {
		t.Fatal("missing targeted measurement")
	}
}
