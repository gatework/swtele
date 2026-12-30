package swtele

import (
	"strconv"
	"time"

	"github.com/gatework/netops/v2/evidence"
)

// ComparisonState separates an observed difference from missing or unrelated evidence.
type ComparisonState string

// A match or drift requires comparable intent and runtime observations.
const (
	ComparisonMatch         ComparisonState = "matched"
	ComparisonDrift         ComparisonState = "drifted"
	ComparisonUnknown       ComparisonState = "unknown"
	ComparisonNotApplicable ComparisonState = "not_applicable"
)

// PortComparison describes a single, bounded configuration fact. Only measured
// comparisons have values. An explicit empty VLAN set or no group is "none".
type PortComparison struct {
	Field    string          `json:"field"`
	State    ComparisonState `json:"state"`
	Reason   string          `json:"reason,omitempty"`
	Expected string          `json:"expected,omitempty"`
	Actual   string          `json:"actual,omitempty"`
}

// ComparePort compares one interface with its indexed intent. Coverage must
// describe the selected round, so inherited observations cannot prove recovery.
// An unset window uses the default correlation limit of 30 minutes.
func (d *Device) ComparePort(i *Interface, intent *PortConfig, coverage evidence.Coverage, maxSkew time.Duration) []PortComparison {
	if maxSkew <= 0 {
		maxSkew = 30 * time.Minute
	}
	result := []PortComparison{{Field: "mode"}, {Field: "pvid"}, {Field: "allowed"}, {Field: "admin"}, {Field: "aggregate"}}
	if gap := d.portComparisonGap(i, intent, coverage, maxSkew); gap != "" {
		for idx := range result {
			result[idx].unavailable(gap)
		}
		return result
	}
	want := intent.Intent()
	// Apply the same enum, range and interface-name validation to both sides.
	runtime := PortConfig{Aggregate: i.Aggregate}
	if s := i.Switching; s != nil {
		runtime.Mode, runtime.PVID, runtime.Allowed = s.Mode, s.PVID, s.Allowed
	}
	got := runtime.Intent()
	compareSwitching(result[:3], i.Kind, want, got)
	admin, group := &result[3], &result[4]
	if i.Kind != KindPhysical {
		admin.exclude("not_physical")
		group.exclude("not_physical")
		return result
	}
	if want.Admin == StateUnknown || i.Admin != StateUp && i.Admin != StateDown {
		admin.unavailable("admin_unknown")
	} else {
		admin.compare(string(want.Admin), string(i.Admin))
	}
	switch {
	case !coverage.Complete(DimAggregates) || !d.Coverage.Complete(DimAggregates):
		group.unavailable("aggregates_incomplete")
	case d.CollectedAt(DimAggregates).IsZero():
		group.unavailable("aggregate_time_missing")
	case !d.portTimesWithin(maxSkew, d.CollectedAt(DimAggregates)):
		group.unavailable("observation_skew")
	case want.Aggregate == "" || got.Aggregate == "":
		group.unavailable("invalid_aggregate")
	default:
		group.compare(want.Aggregate, got.Aggregate)
	}
	return result
}

func (d *Device) portComparisonGap(i *Interface, intent *PortConfig, coverage evidence.Coverage, maxSkew time.Duration) string {
	switch {
	case d == nil || i == nil:
		return "interface_missing"
	case d.Config == nil || intent == nil:
		return "intent_missing"
	case !coverage.Complete(DimConfig) || !d.Coverage.Complete(DimConfig):
		return "config_incomplete"
	case !coverage.Complete(DimInterfaces) || !d.Coverage.Complete(DimInterfaces):
		return "interfaces_incomplete"
	case d.Config.TimeBasis == "file_mtime" || d.Config.TimeBasis == "batch_generated":
		return d.Config.TimeBasis
	case d.Config.At.IsZero() || d.CollectedAt(DimConfig).IsZero() || d.CollectedAt(DimInterfaces).IsZero():
		return "observation_time_missing"
	case d.Config.TimeBasis != "observed" && d.Config.TimeBasis != "observation":
		return "config_time_unknown"
	case !d.Config.At.Equal(d.CollectedAt(DimConfig)):
		return "config_time_mismatch"
	case !d.portTimesWithin(maxSkew, d.Config.At):
		return "observation_skew"
	}
	if d.Config.Source == "native" || d.Config.Source == "backup" {
		if d.Backup == nil || d.Backup.DeviceKey != ObservationKey(d.Identity) {
			return "identity_mismatch"
		}
		if !d.Backup.At.Equal(d.Config.At) {
			return "backup_time_mismatch"
		}
	}
	return ""
}

func (d *Device) portTimesWithin(limit time.Duration, at time.Time) bool {
	earliest, latest := d.Config.At, d.Config.At
	for _, t := range [...]time.Time{d.CollectedAt(DimInterfaces), at} {
		if t.Before(earliest) {
			earliest = t
		}
		if t.After(latest) {
			latest = t
		}
	}
	return latest.Sub(earliest) <= limit
}

func compareSwitching(fields []PortComparison, kind Kind, want, got PortIntent) {
	switch {
	case kind != KindPhysical && kind != KindAggregate:
		for n := range fields {
			fields[n].exclude("not_switchport")
		}
		return
	case want.Aggregate != "none" || got.Aggregate != "none":
		for n := range fields {
			fields[n].exclude("aggregate_member")
		}
		return
	case want.Mode == ModeUnknown || got.Mode == ModeUnknown:
		for n := range fields {
			fields[n].unavailable("mode_unknown")
		}
		return
	}
	mode, pvid, allowed := &fields[0], &fields[1], &fields[2]
	mode.compare(string(want.Mode), string(got.Mode))
	switch {
	case want.Mode != got.Mode || want.Mode == ModeRouted:
		pvid.exclude("incompatible_modes")
	case want.PVID == 0 || got.PVID == 0:
		pvid.unavailable("pvid_unknown")
	default:
		pvid.compare(strconv.Itoa(want.PVID), strconv.Itoa(got.PVID))
	}
	switch {
	case want.Mode != ModeTrunk || got.Mode != ModeTrunk:
		allowed.exclude("not_trunk")
	case want.Allowed == "" || got.Allowed == "":
		allowed.unavailable("allowed_unknown")
	default:
		allowed.compare(want.Allowed, got.Allowed)
	}
}

func (c *PortComparison) compare(want, got string) {
	c.State = ComparisonMatch
	if want != got {
		c.State = ComparisonDrift
	}
	c.Expected, c.Actual = want, got
}

func (c *PortComparison) unavailable(reason string) {
	c.State, c.Reason = ComparisonUnknown, reason
}

func (c *PortComparison) exclude(reason string) {
	c.State, c.Reason = ComparisonNotApplicable, reason
}
