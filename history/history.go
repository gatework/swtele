// Package history defines immutable publication inputs and query results shared
// by history adapters and their callers. It performs no I/O.
package history

import (
	"encoding/json"

	"time"

	"github.com/gatework/netops/v2/assess"

	"github.com/gatework/netops/v2/evidence"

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

// Batch is the catalog entry of an indexed ledger.
type Batch struct {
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
	TableEvidence
	ARP *swtele.ARPEntry `json:"arp,omitempty"`
	FDB *swtele.MACEntry `json:"fdb,omitempty"`
}

// ArchivedChange preserves the stable device identity in the recorded comparison.
type ArchivedChange struct {
	delta.Change
	DeviceID string `json:"device_id"`
}

// Change records a change against its comparison batch.
type Change struct {
	ArchivedChange
	Batch    string    `json:"batch"`
	Previous string    `json:"previous"`
	At       time.Time `json:"at"`
}

// ComparisonGap keeps the comparison pair and the side missing evidence.
type ComparisonGap struct {
	Batch    string    `json:"batch"`
	Previous string    `json:"previous"`
	At       time.Time `json:"at"`
	Gap      delta.Gap `json:"not_comparable"`
}

// Risk records the rule outcomes and findings under one policy.
type Risk struct {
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

// Projection is a complete, deterministic projection of one published batch.
type Projection struct {
	PolicySource string
	Manifest     ledger.Manifest
	Ledger       *ledger.Ledger
	Snapshot     metrics.Snapshot
	Changes      []delta.Change
	Gaps         []delta.Gap
	Previous     string
	Risks        []Risk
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
	Gaps                 int64 `json:"comparison_gaps"`
	Changes              int64 `json:"changes"`
	Risks                int64 `json:"risks"`
	Endpoints            int64 `json:"endpoints"`
}

// DailyMetric summarizes one UTC day of actual observations. Counter growth
// includes only positive intervals and reset observations start a new baseline.
type DailyMetric struct {
	Interrupted    bool           `json:"interrupted,omitempty"`
	WindowSeconds  float64        `json:"window_seconds,omitempty"`
	DeviceKey      string         `json:"device_key,omitempty"`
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
