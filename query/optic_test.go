package query_test

import (
	"testing"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/query"
)

func TestNoDOMRequiresUnsupportedEvidence(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		optic swtele.Transceiver
		want  bool
	}{
		{swtele.Transceiver{}, false},
		{swtele.Transceiver{Temp: swtele.Reading{Value: swtele.Some(0.)}}, false},
		{swtele.Transceiver{DOM: swtele.DOMUnsupported}, true},
	} {
		if got := query.NoDOM()(query.OpticRow{Optic: &tc.optic}); got != tc.want {
			t.Errorf("NoDOM(%+v) = %v, want %v", tc.optic, got, tc.want)
		}
	}
}

func TestDarkLaneRetainsOtherDiagnostics(t *testing.T) {
	t.Parallel()
	high := swtele.Reading{Value: swtele.Some(8.), Th: swtele.Thresholds{HighAlarm: swtele.Some(5.)}}
	r := query.OpticRow{
		Port:  &swtele.Interface{Oper: swtele.StateUp},
		Optic: &swtele.Transceiver{Lanes: []swtele.Lane{{Index: 2, RxPower: swtele.Reading{Value: swtele.Some(-40.)}, TxPower: high, Bias: high}}},
	}
	issues := query.Issues(r, 2, 3)
	if len(issues) != 3 {
		t.Fatalf("dark lane: %+v", issues)
	}
	for n, want := range []string{"dark", "tx", "bias"} {
		if i := issues[n]; i.What != want || i.Lane != 2 || i.Level != swtele.LevelAlarm || i.High != (want != "dark") {
			t.Fatalf("%s: %+v", want, i)
		}
	}
}
