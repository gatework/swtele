package query_test

import (
	"testing"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/query"
)

func TestOpticDiagnosticEvidence(t *testing.T) {
	t.Parallel()
	read := func(v float64) swtele.Reading { return swtele.Reading{Value: swtele.Some(v)} }
	hot := read(99)
	hot.Th.HighAlarm = swtele.Some(85.)
	cases := []struct {
		name   string
		x      swtele.Transceiver
		graded bool
		worst  swtele.Level
		issue  string
	}{
		{"empty lanes", swtele.Transceiver{Lanes: []swtele.Lane{{}, {}}}, false, swtele.LevelUnknown, ""},
		{"temperature only", swtele.Transceiver{Temp: hot}, true, swtele.LevelAlarm, "temperature"},
		{"temperature without thresholds", swtele.Transceiver{Temp: read(0)}, true, swtele.LevelUnknown, ""},
		{"unsupported placeholder", swtele.Transceiver{DOM: swtele.DOMUnsupported, Temp: read(0)}, false, swtele.LevelUnknown, ""},
		{"no light without thresholds", swtele.Transceiver{Lanes: []swtele.Lane{{RxPower: read(-40)}}}, true, swtele.LevelAlarm, "dark"},
		{"lane imbalance without thresholds", swtele.Transceiver{Lanes: []swtele.Lane{{RxPower: read(-3)}, {RxPower: read(-8)}}}, true, swtele.LevelUnknown, "spread"},
	}
	for _, tc := range cases {
		r := query.OpticRow{Port: &swtele.Interface{Oper: swtele.StateUp}, Optic: &tc.x}
		if query.NoDOM()(r) != (tc.x.DOM == swtele.DOMUnsupported) {
			t.Errorf("%s: no-DOM classification disagrees with module evidence", tc.name)
		}
		issues := query.Issues(r, 2, 3)
		if query.Graded(r) != tc.graded || query.Worst(r) != tc.worst || query.Abnormal(2, 3)(r) != (tc.issue != "") ||
			len(issues) > 1 || (len(issues) == 0) != (tc.issue == "") || len(issues) == 1 && issues[0].What != tc.issue {
			t.Errorf("%s: graded=%v worst=%q issues=%+v", tc.name, query.Graded(r), query.Worst(r), issues)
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
