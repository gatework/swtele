// Package alert makes deterministic incident and notification decisions from
// already scoped, observed findings. It never fetches or publishes evidence.
package alert

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/swtele/priority"
)

// Incident transitions. Missing observations are not recoveries.
const (
	New       = "new"
	Ongoing   = "ongoing"
	Escalated = "escalated"
	Resolved  = "resolved"
)

// Dispositions preserve the original technical severity. Grouped represents
// one shared notification. Inhibited requires a confirmed primary fault.
const (
	Notify    = "notify"
	Digest    = "digest"
	Recorded  = "recorded"
	Grouped   = "grouped"
	Inhibited = "inhibited"
	Silenced  = "silenced"
	Repeat    = "repeat"
)

// ErrInvalid marks an invalid policy, silence or observation.
var ErrInvalid = errors.New("alert: invalid input")

// ErrNotFound marks an unknown silence.
var ErrNotFound = errors.New("alert: silence not found")

// Policy defines the minimum interval between repeat notices. Zero fields
// default to 15 minutes, 1 hour and 4 hours respectively.
type Policy struct {
	P0 time.Duration `yaml:"p0,omitempty" json:"p0,omitempty"`
	P1 time.Duration `yaml:"p1,omitempty" json:"p1,omitempty"`
	P2 time.Duration `yaml:"p2,omitempty" json:"p2,omitempty"`
}

// Validate rejects invalid reminder intervals.
func (p Policy) Validate() error {
	if p.P0 < 0 || p.P1 < 0 || p.P2 < 0 {
		return errors.Join(ErrInvalid, errors.New("negative reminder interval"))
	}
	return nil
}

// Issue identifies one observation. Key excludes the batch and changing values.
// Proof belongs to the comparison engine and must not leave the local archive.
type Issue struct {
	Key        string          `json:"key"`
	Device     string          `json:"device"`
	Mgmt       string          `json:"mgmt"`
	Generation string          `json:"generation,omitempty"`
	Subject    string          `json:"subject,omitempty"`
	Port       string          `json:"port,omitempty"`
	Site       string          `json:"site,omitempty"`
	Role       string          `json:"role,omitempty"`
	Rule       string          `json:"rule"`
	Summary    string          `json:"summary"`
	Severity   assess.Severity `json:"severity"`
	Priority   priority.Level  `json:"priority"`
	Group      string          `json:"group,omitempty"`
	Critical   bool            `json:"critical,omitempty"`
	Primary    bool            `json:"primary,omitempty"`
	SubObject  bool            `json:"sub_object,omitempty"` // Finer scope than device/port, e.g. a stack member.
	ObservedAt time.Time       `json:"observed_at"`
	Proof      json.RawMessage `json:"-"`
}

// Record is the decision and lifecycle of a single issue. LastNotified tracks
// reservation in the durable notification queue, independent of delivery retries.
type Record struct {
	Issue
	FirstSeen    time.Time      `json:"first_seen"`
	LastSeen     time.Time      `json:"last_seen"`
	LastNotified time.Time      `json:"last_notified,omitzero"`
	Occurrences  int            `json:"occurrences"`
	Highest      priority.Level `json:"highest"`
	State        string         `json:"state"`
	Disposition  string         `json:"disposition"`
	Parent       string         `json:"parent,omitempty"`
	SilenceID    string         `json:"silence_id,omitempty"`
	Count        int            `json:"count"`
	PendingFresh bool           `json:"pending_fresh,omitempty"`
	EscalatedAt  time.Time      `json:"escalated_at,omitzero"`
}

// Round uses wall time At for notification and silence policy. Resolved must
// contain only keys verified as recovered with fresh, comparable evidence.
type Round struct {
	Batch       string
	PublishedAt time.Time
	At          time.Time
	Issues      []Issue
	Resolved    []string
	Policy      Policy
	Notify      bool
	Routes      []string // Each route leases and acknowledges the same event independently.
	TrackOnly   bool     // Replay decisions in a separate namespace without enqueuing.
}

// Decisions is the original verdict for one published batch. A zero time
// means no watch evaluated it. A reservation is not a delivery receipt.
type Decisions struct {
	At      time.Time
	Passive bool
	Records []Record
}

// Snapshot contains decision inputs. Silence records include private audit
// metadata, which must not be forwarded to notification recipients.
type Snapshot struct {
	Active   map[string]Record
	Silences []Silence
}

// Silence is a conjunctive, exact, time-bounded filter. Key and Generation
// optionally bind a particular sub-object or device incarnation.
type Silence struct {
	ID           string    `json:"id"`
	Device       string    `json:"device,omitempty"`
	Port         string    `json:"port,omitempty"`
	Site         string    `json:"site,omitempty"`
	Role         string    `json:"role,omitempty"`
	Generation   string    `json:"generation,omitempty"`
	Key          string    `json:"key,omitempty"`
	Rule         string    `json:"rule"`
	Reason       string    `json:"reason"`
	Actor        string    `json:"actor"`
	CreatedAt    time.Time `json:"created_at"`
	Start        time.Time `json:"start"`
	End          time.Time `json:"end"`
	CanceledAt   time.Time `json:"canceled_at,omitzero"`
	CanceledBy   string    `json:"canceled_by,omitempty"`
	CancelReason string    `json:"cancel_reason,omitempty"`
	Hits         int       `json:"hits"`
}

// Hit is one suppressed observation, without raw device evidence.
type Hit struct {
	Passive bool      `json:"passive,omitempty"`
	Batch   string    `json:"batch"`
	Key     string    `json:"key"`
	At      time.Time `json:"at"`
}

// Delivery is a leased notification. Its ID is stable across retries, while
// Token is local to a single lease and never part of a notification.
type Delivery struct {
	Record
	ID    string    `json:"id"`
	Batch string    `json:"batch"`
	At    time.Time `json:"at"`
	Token string    `json:"-"`
	Route string    `json:"-"`
}

// Store owns the environment's incident state and transactional delivery queue.
type Store interface {
	Snapshot(ctx context.Context) (Snapshot, error)
	Passive(ctx context.Context) (Snapshot, error)
	ObservedLinks(ctx context.Context, batch string, passive bool) (map[string]Record, error)
	Apply(ctx context.Context, round Round) ([]Record, error)
	Claim(ctx context.Context, now time.Time, limit int) ([]Delivery, error)
	ClaimExcept(ctx context.Context, now time.Time, limit int, excluded []string) ([]Delivery, error)
	Finish(ctx context.Context, deliveries []Delivery, success bool) error
	Add(ctx context.Context, silence Silence) (Silence, error)
	Cancel(ctx context.Context, id, actor, reason string, at time.Time) error
	Hits(ctx context.Context, id string) ([]Hit, error)
}

// Load selects a deployment's incident history without involving the other
// notification mode. A nil store describes an uninitialized environment.
func Load(ctx context.Context, store Store, trackOnly bool) (Snapshot, error) {
	if store == nil {
		return Snapshot{}, ctx.Err()
	}
	if trackOnly {
		return store.Passive(ctx)
	}
	return store.Snapshot(ctx)
}
