package workflow

import (
	"context"
	"encoding/json"

	"fmt"

	"slices"
	"time"

	"github.com/gatework/netops/assess"
	"github.com/gatework/netops/cache"

	"github.com/gatework/netops/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/delta"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/metrics"
)

// Retention gives each class its own duration in days.
type Retention struct {
	DetailDays   int `yaml:"detail_days" json:"detail_days"`
	SampleDays   int `yaml:"sample_days" json:"sample_days"`
	DailyDays    int `yaml:"daily_days" json:"daily_days"`
	EndpointDays int `yaml:"endpoint_days" json:"endpoint_days"`
}

// DefaultRetention is the policy for a new archive.
func DefaultRetention() Retention { return Retention{30, 30, 365, 90} }

// HistoricalBatch is the catalog entry of an indexed ledger.
type HistoricalBatch struct {
	Batch  string    `json:"batch"`
	At     time.Time `json:"at"`
	Detail bool      `json:"detail"`
}

// TableEvidence identifies the reporting device, acquisition time and coverage of a table.
type TableEvidence struct {
	Name       string          `json:"name"`
	DeviceID   string          `json:"device_id"`
	Batch      string          `json:"batch"`
	Mgmt       string          `json:"mgmt"`
	ObservedAt time.Time       `json:"observed_at,omitzero"`
	Coverage   evidence.Status `json:"coverage"`
}

// AddressEvidence is one observed ARP or forwarding table entry.
type AddressEvidence struct {
	Name       string           `json:"name"`
	DeviceID   string           `json:"device_id"`
	Batch      string           `json:"batch"`
	Mgmt       string           `json:"mgmt"`
	ObservedAt time.Time        `json:"observed_at,omitzero"`
	Coverage   evidence.Status  `json:"coverage"`
	ARP        *swtele.ARPEntry `json:"arp,omitempty"`
	FDB        *swtele.MACEntry `json:"fdb,omitempty"`
}

// ArchivedChange preserves the stable device identity in the recorded comparison.
type ArchivedChange struct {
	delta.Change
	DeviceID string `json:"device_id"`
}

// HistoricalChange records a change against its comparison batch.
type HistoricalChange struct {
	ArchivedChange
	Batch    string    `json:"batch"`
	Previous string    `json:"previous"`
	At       time.Time `json:"at"`
}

// HistoricalRisk records the rule outcomes and findings under one policy.
type HistoricalRisk struct {
	DeviceID     string            `json:"device_id,omitempty"`
	Scope        string            `json:"scope"`
	Coverage     evidence.Coverage `json:"coverage"`
	Batch        string            `json:"batch"`
	At           time.Time         `json:"at"`
	Mgmt         string            `json:"mgmt"`
	Policy       string            `json:"policy_digest"`
	PolicySource string            `json:"policy_source"`
	Assessment   assess.Assessment `json:"assessment"`
}

// ArchiveBatch is a complete, deterministic projection of one published batch.
type ArchiveBatch struct {
	PolicySource string
	View         *View
	Snapshot     metrics.Snapshot
	Changes      []delta.Change
	Previous     string
	Risks        []HistoricalRisk
	Policy       string
	Sightings    []locate.Sighting
}

// PruneResult counts rows removed, or rows eligible for a preview.
type PruneResult struct {
	FileBatches          int   `json:"file_batches"`
	BackfillBatches      int   `json:"backfill_batches"`
	ExternalPublications int64 `json:"external_publications"`
	Details              int64 `json:"detail_batches"`
	Samples              int64 `json:"samples"`
	Daily                int64 `json:"daily"`
	Changes              int64 `json:"changes"`
	Risks                int64 `json:"risks"`
	Endpoints            int64 `json:"endpoints"`
}

// DailyMetric summarizes one UTC day of actual observations. Counter growth
// includes only positive intervals and reset observations start a new baseline.
type DailyMetric struct {
	DeviceID       string         `json:"device_id"`
	Intervals      int            `json:"intervals,omitempty"`
	PerHour        *float64       `json:"per_hour,omitempty"`
	ElapsedSeconds float64        `json:"elapsed_seconds,omitempty"`
	Day            time.Time      `json:"day"`
	Mgmt           string         `json:"mgmt"`
	Device         string         `json:"device"`
	Port           string         `json:"port,omitempty"`
	Metric         metrics.Metric `json:"metric"`
	Count          int            `json:"count"`
	Min            json.Number    `json:"min"`
	Max            json.Number    `json:"max"`
	Last           json.Number    `json:"last"`
	Mean           *float64       `json:"mean,omitempty"`
	Growth         string         `json:"growth,omitempty"`
	Resets         int            `json:"resets,omitempty"`
}

// BackfillResult counts new and previously indexed publications separately.
type BackfillResult struct {
	Indexed  int `json:"indexed_batches"`
	Repaired int `json:"repaired_batches"`
	Skipped  int `json:"skipped_batches"`
}

func archiveAssess(ctx context.Context, v *View, policy assess.Policy) ([]HistoricalRisk, error) {
	m := v.Manifest
	failed := m.Failed
	if m.Refreshed != nil {
		failed = m.Refreshed.Failed
	}
	refreshed := map[string]bool{}
	if m.Refreshed != nil {
		for _, host := range m.Refreshed.Hosts {
			refreshed[host] = true
		}
	}
	receipts := receiptIndex(m.Receipts)
	var actual []*swtele.Device
	var out []HistoricalRisk
	for _, d := range v.Ledger.Devices() {
		host := d.Identity.Mgmt.String()
		if m.Refreshed != nil && !refreshed[host] {
			if !slices.Contains(failed, host) {
				out = append(out, HistoricalRisk{DeviceID: d.Identity.Normalize().ID, Mgmt: host, Scope: "inherited"})
			}
			continue
		}
		source := *d
		if m.Refreshed != nil {
			source.Coverage = roundCoverage(d, m.Refreshed, receipts[d.Identity.Mgmt])
		}
		actual = append(actual, &source)
	}
	for _, h := range failed {
		if !refreshed[h] {
			out = append(out, HistoricalRisk{Mgmt: h, Scope: "failed"})
		}
	}
	selected := v.ForDevices(actual, nil)
	assessments, err := selected.Assess(ctx, policy, nil)
	if err != nil {
		return nil, err
	}
	scope := "observed"
	if m.ReplayedFrom != "" {
		scope = "replayed"
	}
	for _, r := range assessments {
		out = append(out, HistoricalRisk{DeviceID: r.Device.Identity.Normalize().ID, Scope: scope, Mgmt: r.Device.Identity.Mgmt.String(), Coverage: r.Device.Coverage, Assessment: r.Assessment})
	}
	return out, nil
}
func roundCoverage(d *swtele.Device, refreshed *ledger.Refreshed, rc *cache.Receipt) evidence.Coverage {
	var c evidence.Coverage
	if rc != nil && len(rc.Dimensions) > 0 {
		for _, s := range rc.Dimensions {
			if s.Source == cache.SourceCollected {
				c = c.With(s.Dimension, evidence.Worse(s.Status, d.Coverage.Status(s.Dimension)))
			}
		}
		return c
	}
	if len(refreshed.Dims) == 0 {
		return d.Coverage
	}
	for _, dim := range refreshed.Dims {
		c = c.With(dim, d.Coverage.Status(dim))
	}
	return c
}

// ProjectArchive freezes risk, differences, and observations against the actual comparison batch.
func ProjectArchive(ctx context.Context, v *View, previous *View, policy assess.Policy, source string, snap metrics.Snapshot) (ArchiveBatch, error) {
	p := ArchiveBatch{View: v, Snapshot: snap, PolicySource: source}
	b, err := json.Marshal(policy)
	if len(v.Manifest.AssessPolicy) > 0 {
		b = v.Manifest.AssessPolicy
		policy, err = assess.DecodePolicy(b)
		p.PolicySource = "publication"
	}
	if err != nil {
		return p, fmt.Errorf("workflow: encode archive policy: %w", err)
	}
	p.Policy = string(evidence.DigestOf(b))
	if previous != nil {
		p.Previous = previous.Ledger.Batch
		v = v.WithPrevious(previous)
		p.Changes = delta.Compare(delta.Batch{Ledger: previous.Ledger, Manifest: previous.Manifest}, delta.Batch{Ledger: v.Ledger, Manifest: v.Manifest}, nil, nil).Changes
	}
	p.Risks, err = archiveAssess(ctx, v, policy)
	if err != nil {
		return p, err
	}
	p.Sightings = ArchiveSightings(v)
	return p, nil
}

// ArchiveSightings includes observed endpoint timestamps from the current acquisition.
func ArchiveSightings(v *View) []locate.Sighting {
	rows := v.Sightings(locate.Options{})
	return slices.DeleteFunc(rows, func(s locate.Sighting) bool {
		if s.ObservedAt.IsZero() {
			return true
		}
		if r := v.Manifest.Refreshed; r != nil && s.Mgmt != "" {
			return !slices.Contains(r.Hosts, s.Mgmt) || len(r.Dims) > 0 && !slices.Contains(r.Dims, swtele.DimMAC)
		}
		return false
	})
}
