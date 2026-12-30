package swtele_test

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/set"
	"github.com/gatework/swtele"
)

func comparedPort() (*swtele.Device, *swtele.Interface, *swtele.PortConfig) {
	at := time.Unix(3600, 0).UTC()
	d := swtele.New(device.Device{ID: "core", Mgmt: netip.MustParseAddr("192.0.2.1")}, at)
	for _, dim := range []evidence.Dimension{swtele.DimConfig, swtele.DimInterfaces, swtele.DimAggregates} {
		d.Observe(dim, evidence.StatusComplete)
		d.Collect(dim, at)
	}
	i := d.Interfaces.Ensure("GE1/0/1")
	i.Kind, i.Admin, i.Oper = swtele.KindPhysical, swtele.StateUp, swtele.StateUp
	i.Switching = &swtele.Switchport{Mode: swtele.ModeTrunk, PVID: swtele.Some(10), Allowed: &set.Set[int]{}}
	allowed := set.New(set.Range[int]{Min: 10, Max: 20})
	p := &swtele.PortConfig{Mode: swtele.ModeTrunk, PVID: swtele.Some(20), Allowed: &allowed, Shutdown: swtele.Some(true)}
	d.Config = &swtele.DeviceConfig{Source: "native", TimeBasis: "observed", At: at, Ports: map[string]*swtele.PortConfig{i.Name: p}}
	d.Backup = &swtele.ConfigurationBackup{DeviceKey: swtele.ObservationKey(d.Identity), At: at}
	return d, i, p
}

func TestComparePort(t *testing.T) {
	t.Parallel()
	d, i, p := comparedPort()
	want := []swtele.PortComparison{
		{Field: "mode", State: "matched", Expected: "trunk", Actual: "trunk"},
		{Field: "pvid", State: "drifted", Expected: "20", Actual: "10"},
		{Field: "allowed", State: "drifted", Expected: "10-20", Actual: "none"},
		{Field: "admin", State: "drifted", Expected: "down", Actual: "up"},
		{Field: "aggregate", State: "matched", Expected: "none", Actual: "none"},
	}
	if got := d.ComparePort(i, p, d.Coverage, time.Minute); !slices.Equal(got, want) {
		t.Fatalf("comparisons = %+v, want %+v", got, want)
	}
	i.Switching.Allowed, i.Admin = nil, swtele.StateMonitoring
	p.PVID = swtele.Some(4095)
	got := d.ComparePort(i, p, d.Coverage, time.Minute)
	for _, fact := range got[1:4] {
		if fact.State != swtele.ComparisonUnknown || fact.Expected != "" || fact.Actual != "" || fact.Reason == "" {
			t.Errorf("invalid or absent value became comparable: %+v", fact)
		}
	}
	i.Switching.Mode = swtele.PortMode("not a port mode")
	got = d.ComparePort(i, p, d.Coverage, time.Minute)
	if got[0].State != swtele.ComparisonUnknown || got[0].Actual != "" {
		t.Fatalf("unrecognized mode exposed: %+v", got[0])
	}
}

func TestComparePortRequiresComparableEvidence(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		edit   func(*swtele.Device)
		reason string
	}{
		{"partial decoder", func(d *swtele.Device) { d.Observe(swtele.DimConfig, evidence.StatusPartial) }, "config_incomplete"},
		{"unobserved interface", func(d *swtele.Device) { delete(d.Collected, swtele.DimInterfaces) }, "observation_time_missing"},
		{"unobserved configuration", func(d *swtele.Device) { delete(d.Collected, swtele.DimConfig) }, "observation_time_missing"},
		{"file timestamp", func(d *swtele.Device) { d.Config.TimeBasis = "file_mtime" }, "file_mtime"},
		{"publication time", func(d *swtele.Device) { d.Config.TimeBasis = "batch_generated" }, "batch_generated"},
		{"different inventory device", func(d *swtele.Device) { d.Identity.ID = "replacement" }, "identity_mismatch"},
		{"different backup", func(d *swtele.Device) { d.Backup.At = d.Observed.Add(time.Second) }, "backup_time_mismatch"},
		{"different observation", func(d *swtele.Device) { d.Collect(swtele.DimConfig, d.Observed.Add(-time.Second)) }, "config_time_mismatch"},
		{"out of window", func(d *swtele.Device) { d.Collect(swtele.DimInterfaces, d.Observed.Add(-time.Minute-time.Nanosecond)) }, "observation_skew"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d, i, p := comparedPort()
			round := d.Coverage
			tc.edit(d)
			for _, fact := range d.ComparePort(i, p, round, time.Minute) {
				if fact.State != swtele.ComparisonUnknown || fact.Reason != tc.reason || fact.Expected != "" || fact.Actual != "" {
					t.Errorf("unexpected comparison: %+v", fact)
				}
			}
		})
	}
}

func TestComparePortAggregateRequiresItsOwnObservation(t *testing.T) {
	t.Parallel()
	d, i, p := comparedPort()
	p.Aggregate, i.Aggregate = "BAGG1", "Bridge-Aggregation1"
	d.Collect(swtele.DimInterfaces, d.Observed.Add(-time.Minute))
	got := d.ComparePort(i, p, d.Coverage, time.Minute)
	if got[0].State != swtele.ComparisonNotApplicable || got[4].State != swtele.ComparisonMatch {
		t.Fatalf("equivalent aggregate names at window boundary: %+v", got)
	}
	i.Aggregate = ""
	noGroup := d.Coverage.With(swtele.DimAggregates, evidence.StatusNotRequested)
	got = d.ComparePort(i, p, noGroup, time.Minute)
	if got[3].State != swtele.ComparisonDrift || got[4].State != swtele.ComparisonUnknown {
		t.Fatalf("aggregate coverage affected unrelated admin state: %+v", got)
	}
	got = d.ComparePort(i, p, d.Coverage, time.Minute)
	if got[4].State != swtele.ComparisonDrift || got[4].Actual != "none" {
		t.Fatalf("missing member with complete coverage: %+v", got[4])
	}
	i.Aggregate = "arbitrary input"
	got = d.ComparePort(i, p, d.Coverage, time.Minute)
	if got[4].State != swtele.ComparisonUnknown || got[4].Actual != "" {
		t.Fatalf("invalid aggregate exposed: %+v", got[4])
	}
	i.Aggregate = ""
	d.Collected[swtele.DimAggregates] = d.Observed.Add(time.Second)
	got = d.ComparePort(i, p, d.Coverage, time.Minute)
	if got[4].Reason != "observation_skew" || got[3].State != swtele.ComparisonDrift {
		t.Fatalf("aggregate outside combined window: %+v", got)
	}
}
