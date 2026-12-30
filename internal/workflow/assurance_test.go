package workflow

import (
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
)

func TestReviewRequiresEverySampleToAdvance(t *testing.T) {
	t.Parallel()
	first := time.Unix(1, 0).UTC()
	second := first.Add(time.Second)
	next := []time.Time{second, second, second, second}
	for _, prior := range []bool{false, true} {
		before := []time.Time{first, first, first, first}
		if advanced(before, next, prior) == prior {
			t.Fatal("incorrect clock direction")
		}
		for i := range before {
			for _, at := range []time.Time{{}, second, second.Add(time.Hour)} {
				before[i] = at
				if advanced(before, next, false) || advanced(next, before, true) {
					t.Error("clock gap allowed a transition", i, at)
				}
			}
			before[i] = first
		}
	}
	// Stored model timestamps cannot substitute for missing measurement clocks.
	clocks := sampleClocks(&swtele.Device{Observed: second}, []evidence.Dimension{swtele.DimOptics, swtele.DimInterfaces})
	if advanced([]time.Time{first, first}, clocks, false) {
		t.Fatal("device time invented evidence")
	}
}
