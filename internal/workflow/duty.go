package workflow

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/alert"
	"github.com/gatework/swtele/diagnosis"
	"github.com/gatework/swtele/priority"
)

// Action identifies a read operation and the parameters to repeat it on the same batch.
type Action struct {
	Operation string         `json:"operation"`
	Arguments map[string]any `json:"arguments"`
}

// DutyReport keeps counts before paging. Only the items in this page are enriched.
type DutyReport struct {
	Environment  string           `json:"environment"`
	Batch        string           `json:"batch"`
	Previous     string           `json:"previous_batch,omitempty"`
	Mode         string           `json:"alert_mode"`
	View         string           `json:"view"`
	Cursor       string           `json:"cursor"`
	PublishedAt  time.Time        `json:"published_at"`
	LastObserved time.Time        `json:"last_observed_at,omitzero"`
	DecidedAt    time.Time        `json:"decided_at,omitzero"`
	Summary      DutySummary      `json:"summary"`
	Candidates   []CauseCandidate `json:"candidates,omitempty"`
	Items        []DutyItem       `json:"items"`
}

// ResultStatus describes the whole selection, even if this page only shows
// confirmed faults. Saved decisions are complete as a record of that run.
func (d *DutyReport) ResultStatus() string {
	if d.View != "decisions" && (d.Summary.Unobserved > 0 || d.Summary.Pending > 0) {
		return "partial"
	}
	return "ok"
}

// DutySummary distinguishes raw findings, visible groups, and missing evidence.
type DutySummary struct {
	Devices       int `json:"devices"`
	Unobserved    int `json:"unobserved"`
	InterfaceGaps int `json:"interface_gaps"`
	AggregateGaps int `json:"aggregate_gaps"`
	Total         int `json:"total"`
	Visible       int `json:"visible"`
	Urgent        int `json:"urgent"`
	Pending       int `json:"pending"`
	New           int `json:"new"`
	Ongoing       int `json:"ongoing"`
	Escalated     int `json:"escalated"`
	Resolved      int `json:"resolved"`
	Unverified    int `json:"unverified"`
	Silenced      int `json:"silenced"`
	Grouped       int `json:"grouped"`
	Inhibited     int `json:"inhibited"`
	Deferred      int `json:"deferred"`
}

// DutyItem omits comparison proofs, raw captures and private silence metadata.
type DutyItem struct {
	DeviceKey    string        `json:"device_key,omitempty"`
	Measurements []Measurement `json:"measurements,omitempty"`
	metrics      []string
	Evidence     string          `json:"evidence,omitempty"`
	Importance   string          `json:"importance,omitempty"`
	Key          string          `json:"key"`
	Mgmt         string          `json:"mgmt"`
	Device       string          `json:"device,omitempty"`
	Port         string          `json:"port,omitempty"`
	Role         string          `json:"role,omitempty"`
	Rule         string          `json:"rule"`
	Priority     priority.Level  `json:"priority"`
	Severity     assess.Severity `json:"severity"`
	State        string          `json:"state"`
	Disposition  string          `json:"disposition"`
	Summary      string          `json:"summary"`
	Count        int             `json:"count"`
	ObservedAt   time.Time       `json:"observed_at"`
	Reasons      []string        `json:"reasons,omitempty"`
	Risk         string          `json:"risk,omitempty"`
	Impact       *Impact         `json:"impact,omitempty"`
	NextActions  []Action        `json:"next_actions,omitempty"`
	Action       Action          `json:"action"`
}

// Pending describes a previously confirmed outage without a fresh verdict.
const Pending = "pending_review"

// DutyInput binds an immutable ledger, scoped records and the incident
// snapshot used for this query. Decisions never use current reminder clocks.
type DutyInput struct {
	Environment, Mode                 string
	Devices                           []*swtele.Device
	Missing                           int
	Review, Previous                  *Review
	Records                           []alert.Record
	Snapshot                          alert.Snapshot
	Now                               time.Time
	Decisions                         *alert.Decisions
	Historical, Changes               bool
	Expanded, IncludeMuted, OnlyMuted bool
	Matches                           func(alert.Issue) bool
}

// Duty projects one ordered list for both terminal and linked clients.
// The historical decision path consumes only records saved by watch.
func (v *View) Duty(in DutyInput) DutyReport {
	d := DutyReport{Environment: in.Environment, Batch: v.Ledger.Batch, Mode: cmp.Or(in.Mode, "shadow"), PublishedAt: v.Ledger.At, View: "current", Items: []DutyItem{}}
	d.coverage(v, in.Devices, in.Missing)
	if log := in.Decisions; log != nil {
		d.View, d.Mode, d.DecidedAt = "decisions", "active", log.At
		if log.Passive {
			d.Mode = "passive"
		}
		for _, r := range SelectedDecisions(log.Records, in.Devices) {
			d.add(in, r, Ranked{})
		}
	} else {
		if in.Historical {
			d.View = "historical"
		}
		d.assessed(v, in)
		if !in.Historical && !in.OnlyMuted {
			d.Candidates = v.CommonCauses(in)
		}
	}
	slices.SortFunc(d.Items, func(a, b DutyItem) int {
		return cmp.Or(cmp.Compare(a.bucket(), b.bucket()), cmp.Compare(a.Priority, b.Priority), priority.CompareImportance(a.Importance, b.Importance), cmp.Compare(a.Key, b.Key))
	})
	d.Summary.Visible = len(d.Items)
	d.Cursor = d.cursor()
	return d
}

// Page enriches only the requested slice. A retained decision must never
// inherit an impact estimate calculated with a later policy.
func (d *DutyReport) Page(v *View, start, end int) {
	d.Items = d.Items[start:end]
	round := v.Manifest.Round()
	var now, before *MeasurementIndex
	for i := range d.Items {
		item := &d.Items[i]
		args := map[string]any{"batch": d.Batch, "target": item.Mgmt, "device": true}
		if item.Port != "" {
			args["port"] = item.Port
		}
		item.Action = Action{Operation: "swtele.diagnose", Arguments: args}
		if d.View != "decisions" && item.State != Pending && item.State != alert.Resolved {
			item.Impact = v.portImpact(round, item.Mgmt, item.Port)
			if strings.HasPrefix(item.Rule, "config.") && item.DeviceKey != "" && item.Disposition != alert.Silenced {
				var seq diagnosticSequence
				seq.config(-1, item.Mgmt, item.Port, d.Batch, d.Previous)
				for _, step := range seq {
					step.DeviceKey = item.DeviceKey
					item.NextActions = append(item.NextActions, step.Action(nil))
				}
			}
			if len(item.metrics) != 0 {
				if now == nil {
					now, before = v.Measurements(), v.ComparisonBase().Measurements()
				}
				item.measure(now, before)
			}
		}
	}
}

// measure describes the readings behind a finding. Do not substitute a
// newer sample for a pending review, historic decision or replaced device.
func (i *DutyItem) measure(now, before *MeasurementIndex) {
	dev := now.view.Ledger.Device(i.Mgmt)
	if dev == nil || swtele.ObservationKey(dev.Identity) != i.DeviceKey {
		return
	}
	for _, metric := range i.metrics {
		var base *MeasurementIndex
		if MeasurementDimension(metric) == swtele.DimCounters {
			base = before
		}
		i.Measurements = append(i.Measurements, now.Read(dev, i.Port, metric, base))
	}
}

func (d *DutyReport) coverage(v *View, devices []*swtele.Device, missing int) {
	round := v.Manifest.Round()
	s := &d.Summary
	s.Devices, s.Unobserved = len(devices)+missing, missing
	s.InterfaceGaps, s.AggregateGaps = missing, missing
	for _, dev := range devices {
		if round.HostGap(dev.Identity.Mgmt.String()) != "" {
			s.Unobserved++
		}
		if !round.Status(dev, swtele.DimInterfaces).Complete() {
			s.InterfaceGaps++
		}
		if !round.Status(dev, swtele.DimAggregates).Complete() {
			s.AggregateGaps++
		}
		for dim, at := range dev.Collected {
			if at.After(d.LastObserved) && round.Status(dev, dim).Complete() {
				d.LastObserved = at
			}
		}
	}
}

func (d *DutyReport) assessed(v *View, in DutyInput) {
	FoldDigestRepeats(in.Records)
	for _, r := range in.Records {
		r.State = DutyState(in.Previous, r)
		d.add(in, r, in.Review.Ranked[in.Review.Index[r.Key]])
	}
	if !in.Historical {
		for _, r := range in.Review.PendingReview(in.Devices, in.Snapshot, in.Now) {
			d.add(in, r, Ranked{})
		}
	}
	if in.Previous == nil {
		return
	}
	d.Previous = v.Prev.Batch
	if in.OnlyMuted {
		return
	}
	recovered, unknown := in.Review.Recoveries(in.Previous, func(issue alert.Issue) bool {
		if !in.Historical {
			if _, pending := in.Snapshot.Active[issue.Key]; pending && issue.Priority <= priority.P1 {
				return false
			}
		}
		return in.Matches(issue)
	})
	d.Summary.Unverified += unknown
	for _, r := range recovered {
		r.State = alert.Resolved
		d.add(in, r, in.Previous.Ranked[in.Previous.Index[r.Key]])
	}
}

func (d *DutyReport) add(in DutyInput, r alert.Record, finding Ranked) {
	if !in.Matches(r.Issue) {
		return
	}
	s := &d.Summary
	muted := r.SilenceID != "" || r.Disposition == alert.Silenced
	if in.OnlyMuted && !muted {
		return
	}
	if r.State == alert.Resolved {
		s.Resolved++
		if !in.Changes && in.Decisions == nil {
			return
		}
	} else if r.State != Pending {
		s.Total++
		switch r.State {
		case Unverified:
			s.Unverified++
		case alert.New:
			s.New++
		case alert.Ongoing:
			s.Ongoing++
		case alert.Escalated:
			s.Escalated++
		}
	}
	if muted {
		s.Silenced++
		if !in.IncludeMuted && !in.OnlyMuted {
			return
		}
	}
	if r.State == Pending {
		s.Pending++
	}
	if !muted && r.State != Pending && r.State != alert.Resolved {
		switch r.Disposition {
		case alert.Grouped:
			s.Grouped++
		case alert.Inhibited:
			s.Inhibited++
		default:
			if r.Priority <= priority.P1 {
				s.Urgent++
			}
			if r.Priority > priority.P2 {
				s.Deferred++
			}
		}
		if !in.Expanded && (r.Priority > priority.P2 || r.Disposition == alert.Grouped || r.Disposition == alert.Inhibited) {
			return
		}
	}
	rank := finding.Rank
	d.Items = append(d.Items, DutyItem{DeviceKey: r.Generation, metrics: diagnosis.MetricsForFinding(finding.Finding), Evidence: dutyMeasurement(finding), Importance: rank.Importance, Key: r.Key, Device: r.Device, Mgmt: r.Mgmt, Port: r.Port, Role: r.Role, Rule: r.Rule, Priority: r.Priority, Severity: r.Severity,
		State: r.State, Disposition: r.Disposition, Summary: r.Summary, Count: r.Count, ObservedAt: r.ObservedAt, Reasons: rank.Reasons, Risk: rank.Impact})
}

func (i *DutyItem) bucket() int {
	switch {
	case i.Disposition == alert.Silenced:
		return 4
	case i.State == alert.Resolved:
		return 3
	case i.State == Pending:
		return 1
	case i.Priority <= priority.P1:
		return 0
	default:
		return 2
	}
}

// cursor detects drift in the ordered list, including a maintenance window
// starting or ending between pages. It carries no authorization.
func (d *DutyReport) cursor() string {
	h := evidence.NewHasher("swtele/duty/v1").String("environment", d.Environment).String("batch", d.Batch).String("mode", d.Mode).String("previous", d.Previous)
	for _, item := range d.Items {
		h.String("key", item.Key).String("state", item.State).String("rank", string(item.Priority)).String("decision", item.Disposition).Int("count", int64(item.Count))
	}
	return d.View + "-" + string(h.Sum())
}

// Project only measured values from known rules. Do not forward arbitrary
// finding fields, configuration differences or device-provided prose.
func dutyMeasurement(f Ranked) string {
	switch f.Finding.Rule {
	case "counters.error_growth", "counters.discard_growth", "capacity.utilization", "health.cpu", "health.memory", "optics.rx_power", "optics.rx_margin":
		return f.Finding.Detail
	}
	return ""
}
