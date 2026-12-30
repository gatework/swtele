package capacity_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/capacity"
)

func TestDevice(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 31, 0, 0, 0, 0, time.UTC)
	d := swtele.New(device.Device{Name: "sw1", Mgmt: netip.MustParseAddr("192.0.2.1")}, now)
	add := func(name string, oper swtele.State, f func(*swtele.Interface)) {
		i := d.Interfaces.Ensure(name)
		i.Kind, i.Admin, i.Oper = swtele.KindPhysical, swtele.StateUp, oper
		f(i)
	}
	add("GE1/0/1", swtele.StateDown, func(i *swtele.Interface) { i.Flap.Never = true })
	add("GE1/0/2", swtele.StateDown, func(i *swtele.Interface) { i.Flap.Since = swtele.Some(90 * 24 * time.Hour) })
	add("GE1/0/3", swtele.StateDown, func(i *swtele.Interface) { i.Flap.Since = swtele.Some(time.Hour) })
	add("GE1/0/4", swtele.StateUp, func(i *swtele.Interface) {
		i.Speed, i.Rates.InBps = swtele.Some[uint64](1e9), swtele.Some(9e8)
	})
	add("GE1/0/5", swtele.StateDown, func(i *swtele.Interface) { i.Admin = swtele.StateDown })
	add("GE1/0/6", swtele.StateStandby, func(i *swtele.Interface) { i.Flap.Never = true })
	add("GE1/0/7", swtele.StateUnknown, func(i *swtele.Interface) { i.Flap.Never = true })
	for name, cause := range map[string]swtele.DownCause{
		"GE1/0/8": swtele.CauseErrDisabled, "GE1/0/9": swtele.CauseSTP,
		"GE1/0/10": swtele.CauseSuspended, "GE1/0/11": swtele.CauseAggregate,
		"GE1/0/12": swtele.CauseNone, "GE1/0/13": swtele.CauseNone, "GE1/0/14": swtele.CauseNone,
	} {
		add(name, swtele.StateDown, func(i *swtele.Interface) { i.DownCause, i.Flap.Never = cause, true })
	}
	d.Config = &swtele.DeviceConfig{Ports: map[string]*swtele.PortConfig{"GE1/0/12": {Aggregate: "BAGG1"}}}
	d.Aggregates = []swtele.Aggregate{{Name: "BAGG2", Members: []swtele.AggMember{{Port: "GigabitEthernet1/0/13"}}}}
	d.L2.STP.Ports = []swtele.STPPort{{Port: "GE1/0/14", Down: true}}
	s := capacity.Device(d, capacity.Options{})
	if s.Physical != 14 || s.Up != 1 || s.Down != 10 || s.Spare != 3 || s.Disabled != 1 || s.Other != 2 {
		t.Errorf("counts %+v", s)
	}
	if len(s.Idle) != 2 || !s.Idle[0].Never || s.Idle[1].Port != "GE1/0/2" {
		t.Errorf("idle %+v", s.Idle)
	}
	if len(s.Hot) != 1 || s.Hot[0].Percent != 90 {
		t.Errorf("hot %+v", s.Hot)
	}
}

func TestDeviceRejectsUnmeasuredIdleAndHotPorts(t *testing.T) {
	t.Parallel()
	d := swtele.New(device.Device{Mgmt: netip.MustParseAddr("192.0.2.1")}, time.Unix(1, 0))
	down, up := d.Interfaces.Ensure("GE1/0/1"), d.Interfaces.Ensure("GE1/0/2")
	down.Kind, down.Admin, down.Oper = swtele.KindPhysical, swtele.StateUp, swtele.StateDown
	down.Flap.Since = swtele.Some(40 * 24 * time.Hour)
	up.Kind, up.Admin, up.Oper = swtele.KindPhysical, swtele.StateUp, swtele.StateUp
	up.Speed, up.Rates.InBps = swtele.Some[uint64](1e9), swtele.Some(9e8)
	if got := capacity.Device(d, capacity.Options{IdleDays: 1 << 30}); len(got.Idle) != 0 {
		t.Fatal("large idle window overflowed")
	}
	d.Observe(swtele.DimFlap, evidence.StatusFailed)
	d.Observe(swtele.DimRates, evidence.StatusPartial)
	if got := capacity.Device(d, capacity.Options{}); len(got.Idle) != 0 || len(got.Hot) != 0 || got.Spare != 1 {
		t.Fatalf("retained values from incomplete observations: %+v", got)
	}
	d.Observe(swtele.DimAggregates, evidence.StatusFailed)
	if got := capacity.Device(d, capacity.Options{}); got.Spare != 0 {
		t.Fatalf("unknown aggregate membership claimed as spare: %+v", got)
	}
}

func TestAmbiguousReservationIsNotSpare(t *testing.T) {
	t.Parallel()
	d := swtele.New(device.Device{Mgmt: netip.MustParseAddr("192.0.2.1")}, time.Unix(3600, 0))
	i := d.Interfaces.Ensure("GE1/0/2")
	i.Kind, i.Admin, i.Oper, i.Flap.Never = swtele.KindPhysical, swtele.StateUp, swtele.StateDown, true
	d.Config = &swtele.DeviceConfig{Ports: map[string]*swtele.PortConfig{
		"GE1/0/2":              {Shutdown: swtele.Some(false)},
		"GigabitEthernet1/0/2": {Shutdown: swtele.Some(true)},
	}}
	d.Observe(swtele.DimConfig, evidence.StatusComplete)
	s := capacity.Device(d, capacity.Options{})
	if s.Down != 1 || s.Spare != 0 || len(s.Idle) != 0 {
		t.Fatalf("unverified spare capacity: %+v", s)
	}
}
