package delta_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/set"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/delta"
	"github.com/gatework/swtele/ledger"
)

const (
	portAlias     = "GE1/0/1"
	canonicalPort = "gigabitethernet1/0/1"
)

func intentDevice(port string, at time.Time) *swtele.Device {
	d := dev("192.0.2.1", true, "unit", false)
	d.Observe(swtele.DimConfig, evidence.StatusComplete)
	d.Collect(swtele.DimConfig, at)
	d.Config = &swtele.DeviceConfig{At: at, Source: ledger.ConfigSourceSnapshot, TimeBasis: "observed", Ports: map[string]*swtele.PortConfig{
		port: {Shutdown: swtele.Some(false), Mode: swtele.ModeTrunk, PVID: swtele.Some(10), Allowed: new(set.New(set.Range[int]{Min: 1, Max: 3})), Aggregate: "Po1"},
	}}
	return d
}

func portPair() (*swtele.Device, *swtele.Device) {
	at := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
	a, b := intentDevice(portAlias, at), intentDevice(canonicalPort, at.Add(time.Minute))
	b.Config.TimeBasis, b.Config.Source = "observation", ledger.ConfigSourceExternal
	return a, b
}

func intentBatch(name string, d *swtele.Device) delta.Batch {
	return delta.Batch{Ledger: ledger.New(name, d.Observed, []*swtele.Device{d}), Manifest: ledger.Manifest{Batch: name, Devices: []string{d.Identity.Mgmt.String()}}}
}

func TestComparePorts(t *testing.T) {
	t.Parallel()
	a, b := portPair()
	p := b.Config.Ports[canonicalPort]
	p.Aggregate = "Port-channel1"
	p.Desc, p.VRF, p.MTU = "private-note", "private-customer", swtele.Some(9000)
	if changes, gaps := delta.ComparePorts(a, b, portAlias); len(changes) != 0 || len(gaps) != 0 {
		t.Fatalf("alias or unprojected facts changed intent: %+v %+v", changes, gaps)
	}
	p.Shutdown, p.Mode, p.PVID, p.Aggregate = swtele.Some(true), swtele.ModeHybrid, swtele.Some(20), ""
	p.Allowed = new(set.New(set.Range[int]{Min: 3, Max: 4094}))
	got, gaps := delta.ComparePorts(a, b, "Gi1/0/1")
	want := []delta.PortConfigChange{
		{Port: canonicalPort, Field: "admin", Before: "up", After: "down"},
		{Port: canonicalPort, Field: "mode", Before: "trunk", After: "hybrid"},
		{Port: canonicalPort, Field: "pvid", Before: "10", After: "20"},
		{Port: canonicalPort, Field: "allowed", Before: "1-3", After: "3-4094", Added: "4-4094", Removed: "1-2"},
		{Port: canonicalPort, Field: "aggregate", Before: "port-channel1", After: "none"},
	}
	if len(gaps) != 0 || !slices.Equal(got, want) {
		t.Fatalf("changes=%+v gaps=%+v", got, gaps)
	}
	diff := delta.Compare(intentBatch("old", a), intentBatch("new", b), []delta.Kind{delta.ConfigPort}, nil)
	if len(diff.Changes) != len(want) || len(diff.Gaps) != 0 {
		t.Fatalf("config comparison: %+v", diff)
	}
	for _, x := range diff.Changes {
		if x.Kind != delta.ConfigPort || x.Key != canonicalPort+" "+x.Field || !x.BeforeAt.Equal(a.Config.At) || !x.AfterAt.Equal(b.Config.At) {
			t.Fatalf("unbound change: %+v", x)
		}
	}
	diff = delta.Compare(intentBatch("old", a), intentBatch("new", b), []delta.Kind{delta.VLAN}, nil)
	if len(diff.Changes) != 0 || len(diff.Gaps) != 0 {
		t.Fatalf("config leaked into VLAN changes: %+v", diff)
	}
}

func TestComparePortsGaps(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, reason string
		edit         func(*swtele.Device)
	}{
		{"replaced", "identity_changed", func(d *swtele.Device) { d.Identity.ID = "replacement" }},
		{"partial", "partial", func(d *swtele.Device) { d.Observe(swtele.DimConfig, evidence.StatusPartial) }},
		{"no_intent", "config_missing", func(d *swtele.Device) { d.Config = nil }},
		{"mtime", "config_time_unknown", func(d *swtele.Device) { d.Config.TimeBasis = "file_mtime" }},
		{"batch", "config_time_unknown", func(d *swtele.Device) { d.Config.TimeBasis = "batch_generated" }},
		{"old_schema", "config_time_unknown", func(d *swtele.Device) { d.Config.TimeBasis = "" }},
		{"zero", "config_time_unknown", func(d *swtele.Device) { d.Config.At = time.Time{} }},
		{"mismatched_clock", "config_time_unknown", func(d *swtele.Device) { d.Config.At = d.Config.At.Add(time.Hour) }},
		{"reused", "config_time_not_advanced", func(d *swtele.Device) {
			d.Config.At = d.Config.At.Add(-time.Minute)
			d.Collect(swtele.DimConfig, d.Config.At)
		}},
		{"earlier", "config_time_not_advanced", func(d *swtele.Device) {
			d.Config.At = d.Config.At.Add(-time.Hour)
			d.Collect(swtele.DimConfig, d.Config.At)
		}},
		{"conflicting_alias", "config_port_conflict", func(d *swtele.Device) { d.Config.Ports[portAlias] = &swtele.PortConfig{} }},
		{"missing_port", "config_port_missing", func(d *swtele.Device) { delete(d.Config.Ports, canonicalPort) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a, b := portPair()
			b.Config.Ports[canonicalPort].Shutdown = swtele.Some(true)
			tc.edit(b)
			changes, gaps := delta.ComparePorts(a, b, portAlias)
			if len(changes) != 0 || len(gaps) != 1 || gaps[0].Reason != tc.reason || gaps[0].Batch != "to" || gaps[0].Kind != delta.ConfigPort {
				t.Fatalf("changes=%+v gaps=%+v", changes, gaps)
			}
			diff := delta.Compare(intentBatch("old", a), intentBatch("new", b), []delta.Kind{delta.ConfigPort}, nil)
			want := tc.reason
			// The round gate rejects absent or untimed intent before comparing fields.
			if want == "config_time_unknown" || want == "config_missing" {
				want = "partial"
			}
			if len(diff.Changes) != 0 || len(diff.Gaps) != 1 || diff.Gaps[0].Reason != want || diff.Gaps[0].Batch != "new" {
				t.Fatalf("unbound comparison gap: %+v", diff)
			}
		})
	}
}

func TestComparePortsReusedBackup(t *testing.T) {
	t.Parallel()
	a, b := portPair()
	b.Config.Source = ledger.ConfigSourceNative
	b.Config.Ports[canonicalPort].Shutdown = swtele.Some(true)
	b.Acquisition = map[evidence.Dimension]cache.DimensionReceipt{
		swtele.DimConfigBackup: {Source: cache.SourceReused},
	}
	changes, gaps := delta.ComparePorts(a, b, portAlias)
	if len(changes) != 0 || len(gaps) != 1 || gaps[0].Reason != "config_reused" {
		t.Fatalf("reused backup: %+v %+v", changes, gaps)
	}
}

func TestComparePortsUnknownAndEmpty(t *testing.T) {
	t.Parallel()
	a, b := portPair()
	p := b.Config.Ports[canonicalPort]
	p.Allowed = new(set.Set[int])
	changes, gaps := delta.ComparePorts(a, b, portAlias)
	if len(gaps) != 0 || len(changes) != 1 || changes[0].After != "none" || changes[0].Added != "none" || changes[0].Removed != "1-3" {
		t.Fatalf("empty VLANs: %+v %+v", changes, gaps)
	}
	a.Config.Ports[portAlias].Allowed = nil
	p.Shutdown = swtele.Some(true)
	changes, gaps = delta.ComparePorts(a, b, portAlias)
	if len(changes) != 1 || changes[0].Field != "admin" || len(gaps) != 1 || gaps[0].Batch != "from" || gaps[0].Key != canonicalPort+" allowed" {
		t.Fatalf("unknown VLANs: %+v %+v", changes, gaps)
	}
}

func TestComparePortsRejectsFreeTextAndInvalidVLANs(t *testing.T) {
	t.Parallel()
	a, b := portPair()
	p := b.Config.Ports[canonicalPort]
	p.Mode, p.Aggregate, p.Desc = "private-mode", "private-group", "private-description"
	p.PVID = swtele.Some(-1)
	p.Allowed = new(set.New(set.Range[int]{Min: 1, Max: 4095}))
	b.Config.Ports["private-name"] = p
	diff := delta.Compare(intentBatch("old", a), intentBatch("new", b), []delta.Kind{delta.ConfigPort}, nil)
	body, err := json.Marshal(diff)
	if err != nil || strings.Contains(string(body), "private") || len(diff.Changes) != 0 || len(diff.Gaps) != 5 {
		t.Fatalf("invalid projection: %s, %v", body, err)
	}
}

func TestConfigPortRoundScope(t *testing.T) {
	t.Parallel()
	a, b := portPair()
	b.Config.Ports[canonicalPort].Shutdown = swtele.Some(true)
	after := intentBatch("new", b)
	after.Manifest.Refreshed = &ledger.Refreshed{Hosts: after.Manifest.Devices, Dims: []evidence.Dimension{swtele.DimInterfaces}}
	diff := delta.Compare(intentBatch("old", a), after, []delta.Kind{delta.ConfigPort}, nil)
	if len(diff.Changes) != 0 || len(diff.Gaps) != 1 || diff.Gaps[0].Batch != "new" || diff.Gaps[0].Reason != "not_requested" || !diff.Gaps[0].Affects(delta.ConfigPort) || diff.Gaps[0].Affects(delta.PortState) {
		t.Fatalf("inherited configuration: %+v", diff)
	}
}

func TestPortChangeHardwareReplacement(t *testing.T) {
	t.Parallel()
	a, b := portPair()
	a.System.Serial, b.System.Serial = "first", "replacement"
	a.Observe(swtele.DimVersion, evidence.StatusComplete)
	b.Observe(swtele.DimVersion, evidence.StatusComplete)
	b.Config.Ports[canonicalPort].Shutdown = swtele.Some(true)
	changes, gaps := delta.ComparePorts(a, b, portAlias)
	if len(changes) != 0 || len(gaps) != 1 || gaps[0].Reason != "identity_changed" {
		t.Fatalf("replacement compared: %+v %+v", changes, gaps)
	}
}
