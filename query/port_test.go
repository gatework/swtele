package query_test

import (
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/set"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/query"
)

func TestDriftUsesRoundScope(t *testing.T) {
	t.Parallel()
	q, d := setup(t)
	i := d.Interfaces.Get("GE1/0/1")
	i.Switching = &swtele.Switchport{Mode: swtele.ModeTrunk, PVID: swtele.Some(1), Allowed: &set.Set[int]{}}
	vlans := set.New(set.Range[int]{Min: 10, Max: 20})
	p := &swtele.PortConfig{Mode: swtele.ModeTrunk, Allowed: &vlans, PVID: swtele.Some(10), Shutdown: swtele.Some(true)}
	d.Config = &swtele.DeviceConfig{At: d.Observed, Source: ledger.ConfigSourceSnapshot, TimeBasis: "observed", Ports: map[string]*swtele.PortConfig{"GigabitEthernet1/0/1": p}}
	for _, dim := range []evidence.Dimension{swtele.DimInterfaces, swtele.DimConfig, swtele.DimAggregates} {
		d.Observe(dim, evidence.StatusComplete)
		d.Collect(dim, d.Observed)
	}
	m := ledger.Manifest{Devices: []string{d.Identity.Mgmt.String()}}
	q.MaxSkew = time.Minute
	test := func(want ...string) {
		t.Helper()
		round := m.Round()
		q.Round = &round
		row := q.Ports([]*swtele.Device{d})[0]
		if got := query.Drift(row); !slices.Equal(got, want) || query.Drifted()(row) != (len(want) > 0) {
			t.Fatalf("drift = %v, want %v", got, want)
		}
	}
	test("pvid", "vlans", "admin")
	m.Refreshed = &ledger.Refreshed{Hosts: m.Devices, Dims: []evidence.Dimension{swtele.DimInterfaces}}
	test()
	p.Aggregate = "BAGG1"
	m.Refreshed.Dims = append(m.Refreshed.Dims, swtele.DimConfig)
	test() // A refresh without a backup receipt does not renew intent.
	m.Refreshed = nil
	d.Coverage = d.Coverage.With(swtele.DimAggregates, evidence.StatusNotRequested)
	test("admin")
	d.Coverage = d.Coverage.With(swtele.DimAggregates, evidence.StatusComplete)
	test("admin", "aggregate")
	d.Collect(swtele.DimInterfaces, d.Observed.Add(-time.Minute-time.Nanosecond))
	test()
}

// Older ledgers can contain conflicting spellings even with nominally
// complete decoder coverage. An ambiguous reservation must not disappear.
func TestIdleRejectsAmbiguousIntent(t *testing.T) {
	t.Parallel()
	q, d := setup(t)
	d.Config = &swtele.DeviceConfig{Ports: map[string]*swtele.PortConfig{
		"GE1/0/2":              {Shutdown: swtele.Some(false)},
		"GigabitEthernet1/0/2": {Shutdown: swtele.Some(true)},
	}}
	d.Observe(swtele.DimConfig, evidence.StatusComplete)
	idle := query.Filter(q.Ports([]*swtele.Device{d}), query.Idle(0))
	if len(idle) != 1 || idle[0].Port.Name != "GE1/0/6" {
		t.Fatalf("idle ports: %+v", idle)
	}
}

func TestIdleEvidenceAndRestart(t *testing.T) {
	t.Parallel()
	q, d := setup(t)
	window := 30 * 24 * time.Hour
	idle := query.Idle(window)
	row := func() query.PortRow { return q.Ports([]*swtele.Device{d})[1] }
	if !idle(row()) || !slices.Contains(query.IdleGaps(row()), "uptime") {
		t.Fatal("unmeasured uptime must be visible on a never-flapped candidate")
	}
	d.System.Uptime = swtele.Some(24 * time.Hour)
	if idle(row()) {
		t.Fatal("recently restarted device established thirty days of inactivity")
	}
	d.System.Uptime = swtele.Some(2 * window)
	d.Observe(swtele.DimVersion, evidence.StatusComplete)
	d.Collect(swtele.DimVersion, d.Observed)
	if !idle(row()) || slices.Contains(query.IdleGaps(row()), "uptime") {
		t.Fatal("measured device uptime lost")
	}
	d.Observe(swtele.DimFlap, evidence.StatusPartial)
	if idle(row()) {
		t.Fatal("incomplete downtime accepted")
	}
}

func TestPortVLANUsesAggregateAndExplicitLists(t *testing.T) {
	t.Parallel()
	q, d := setup(t)
	p := d.Interfaces.Get("GE1/0/1")
	p.Aggregate = "Bridge-Aggregation1"
	p.Switching = &swtele.Switchport{Mode: swtele.ModeAccess, PVID: swtele.Some(10)}
	agg := d.Interfaces.Ensure(p.Aggregate)
	agg.Switching = &swtele.Switchport{Mode: swtele.ModeTrunk, PVID: swtele.Some(10), Allowed: new(set.Set[int])}
	r := q.Ports([]*swtele.Device{d})[0]
	if query.VLAN(10)(r) {
		t.Fatal("PVID overrode explicitly empty aggregate VLAN list")
	}
	agg.Switching.Allowed = new(set.New(set.Range[int]{Min: 20, Max: 20}))
	if !query.VLAN(20)(r) {
		t.Fatal("logical VLAN was ignored")
	}
}
