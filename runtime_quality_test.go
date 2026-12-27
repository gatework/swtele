package swtele_test

import (
	"encoding/json"
	"math"
	"testing"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
)

func TestInterfaceJSONIntegrity(t *testing.T) {
	t.Parallel()
	var d swtele.Device
	port := d.Interfaces.Ensure("GE1/0/1")
	port.Oper = swtele.StateUp
	for _, value := range []any{d, &d} {
		body, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		var roundtrip swtele.Device
		if err := json.Unmarshal(body, &roundtrip); err != nil {
			t.Fatal(err)
		}
		if got := roundtrip.Interfaces.Get("GigabitEthernet1/0/1"); got == nil || !got.Up() {
			t.Fatalf("lost interface in %T", value)
		}
	}
	for _, body := range []string{`[null]`, `[{"name":" "}]`, `[{"name":"GE1/0/2"},{"name":"GigabitEthernet1/0/2"}]`} {
		if err := json.Unmarshal([]byte(body), &d.Interfaces); err == nil || d.Interfaces.Len() != 1 || d.Interfaces.Get(port.Name) != port {
			t.Errorf("invalid table accepted or partially replaced receiver: %s", body)
		}
	}
}

func TestRuntimeMeasurements(t *testing.T) {
	t.Parallel()
	c := swtele.CPULoad{Min1: swtele.Some(87.0), Min5: swtele.Some(0.0), Now: swtele.Some(90.0)}
	for _, want := range []float64{0, 90, 87} {
		if got, ok := c.Utilization(); !ok || got != want {
			t.Errorf("CPU = %v, %v, want %v", got, ok, want)
		}
		if want == 0 {
			c.Min5 = swtele.Some(math.NaN())
		} else {
			c.Now = swtele.Some(101.0)
		}
	}
	m := swtele.MemoryUsage{FreeRatio: swtele.Some(-1.0), Used: swtele.Some(uint64(101)), Total: swtele.Some(uint64(100))}
	if _, ok := m.UsedPercent(); ok {
		t.Error("impossible memory usage")
	}
	i := swtele.Interface{Oper: swtele.StateUp, Speed: swtele.Some(uint64(100))}
	for _, n := range []float64{-1, math.NaN(), math.Inf(1)} {
		i.Rates = swtele.Rates{InBps: swtele.Some(n), OutBps: swtele.Some(0.0)}
		if load := i.Utilization(nil); load.In.OK || !load.Out.OK {
			t.Errorf("bad rate contaminated other direction: %+v", load)
		}
	}
}

func TestSparePortNeedsKnownEnabledState(t *testing.T) {
	t.Parallel()
	i := &swtele.Interface{Name: "GE1/0/2", Kind: swtele.KindPhysical, Oper: swtele.StateDown}
	var d swtele.Device
	if d.SparePort(i, nil) {
		t.Error("unknown administrative state treated as enabled")
	}
	i.Admin = swtele.StateUp
	if !d.SparePort(i, nil) {
		t.Error("lost spare candidate")
	}
	for _, dim := range []evidence.Dimension{swtele.DimInterfaces, swtele.DimSTP, swtele.DimConfig, swtele.DimAggregates} {
		for _, status := range []evidence.Status{evidence.StatusFailed, evidence.StatusPartial, evidence.StatusUnsupported} {
			d.Coverage = evidence.Coverage{}.With(dim, status)
			if d.SparePort(i, nil) {
				t.Errorf("admitted spare despite %s %s", dim, status)
			}
		}
	}
}
