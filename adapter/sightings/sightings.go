// Package sightings keeps the attachment history of endpoints across
// batches in one JSON file: for each MAC and IP pair, when it was first
// and last seen, where it is attached, and its recent moves.
package sightings

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"time"

	nstore "github.com/gatework/netops/v2/store"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
)

const (
	file     = "sightings/endpoints.json"
	maxMoves = 10
	limit    = 512 << 20
)

// Store is the sightings file of the data directory.
type Store struct {
	root     *nstore.Store
	readOnly bool
}

// Open opens the store at the data directory root.
func Open(root string) (*Store, error) {
	s, err := nstore.Open(root)
	if err != nil {
		return nil, fmt.Errorf("sightings: %w", err)
	}
	return &Store{root: s}, nil
}

// OpenReadOnly leaves an absent sightings store empty.
func OpenReadOnly(root string) (*Store, error) {
	st, err := nstore.OpenExisting(root)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	return &Store{root: st, readOnly: true}, nil
}

// A cursor and the records it certifies are installed with a single write.
// A skipped publication leaves a gap until history is reconstructed.
type journal struct {
	Revision int              `json:"revision"`
	Batch    string           `json:"batch"`
	Gap      bool             `json:"gap,omitempty"`
	Records  []*locate.Record `json:"records"`
	// A repair before this instant omits observations beyond its cutoff.
	// A later batch must replay them even if it refreshes no endpoints.
	DeferredUntil time.Time `json:"deferred_until,omitzero"`
}

// Record merges the sightings of a published batch and returns the
// endpoints that moved. Records unseen for longer than keep are dropped.
func (s *Store) Record(ctx context.Context, m ledger.Manifest, seen []locate.Sighting, keep time.Duration) ([]locate.Move, error) {
	if s.readOnly {
		return nil, fs.ErrPermission
	}
	lock, err := s.root.Lock(ctx, "sightings", 30*time.Second)
	if err != nil {
		return nil, fmt.Errorf("sightings: %w", err)
	}
	defer func() { _ = lock.Close() }()
	all, j, err := s.load(ctx)
	if err != nil {
		return nil, err
	}
	if m.Batch == "" {
		return nil, errors.New("sightings: missing batch")
	}
	if j.Batch >= m.Batch {
		return nil, nil
	}
	j.Gap = j.Gap || j.Batch != m.Previous || !j.DeferredUntil.IsZero()
	j.Batch = m.Batch
	moves := j.merge(all, seen, m.At, keep)
	if err := s.save(ctx, j, all); err != nil {
		return nil, err
	}
	if j.Gap {
		return nil, nil
	}
	return moves, nil
}

func (j *journal) merge(all map[locate.EndpointKey]*locate.Record, seen []locate.Sighting, at time.Time, keep time.Duration) []locate.Move {
	var moves []locate.Move
	for _, x := range seen {
		if x.ObservedAt.IsZero() {
			continue
		}
		if x.ObservedAt.After(at) {
			j.deferUntil(x.ObservedAt)
			continue
		}
		x.IP = x.IP.Unmap()
		k := x.Key()
		r := all[k]
		// An incremental append cannot reconstruct an out-of-order arrival.
		// Fall back to replay until the journal has been rebuilt.
		if r != nil && x.ObservedAt.Before(r.Last) {
			j.Gap = true
			continue
		}
		if r != nil && x.ObservedAt.Equal(r.Last) {
			continue
		}
		if r == nil {
			r = new(locate.Record)
			all[k] = r
		}
		if r.Observe(x, j.Batch) {
			moves = append(moves, locate.Move{IP: r.IP, MAC: r.MAC, From: r.Moves[0], To: r.Place})
			r.Moves = r.Moves[:min(len(r.Moves), maxMoves)]
		}
	}
	for k, r := range all {
		// A clock rollback also affects endpoints absent from this round.
		// The archive can replay their last observation before the cutoff.
		if r.Last.After(at) {
			j.deferUntil(r.Last)
		}
		if keep > 0 && at.Sub(r.Last) > keep {
			delete(all, k)
		}
	}
	return moves
}

func (j *journal) deferUntil(observed time.Time) {
	j.Gap = true
	if observed.After(j.DeferredUntil) {
		j.DeferredUntil = observed
	}
}

// Records returns nil when the journal cannot prove coverage through batch.
// Passing no IP or MAC selects all records.
func (s *Store) Records(ctx context.Context, batch, ip, mac string) ([]locate.Record, error) {
	all, j, err := s.load(ctx)
	if err != nil || j.Batch == "" || j.Revision != locate.EndpointRevision || batch != "" && (batch != j.Batch || j.Gap) {
		return nil, err
	}
	if parsed, err := swtele.ParseMAC(mac); err == nil {
		mac = parsed.String()
	}
	out := []locate.Record{}
	for _, r := range all {
		if (ip == "" || r.IP == ip) && (mac == "" || r.MAC == mac) {
			out = append(out, *r)
		}
	}
	slices.SortFunc(out, recentFirst)
	return out, nil
}

// Restore atomically installs reconstructed history without rolling back a newer writer.
func (s *Store) Restore(ctx context.Context, m ledger.Manifest, records []locate.Record, keep time.Duration) error {
	if s.readOnly {
		return fs.ErrPermission
	}
	lock, err := s.root.Lock(ctx, "sightings", 30*time.Second)
	if err != nil {
		return fmt.Errorf("sightings: %w", err)
	}
	defer func() { _ = lock.Close() }()
	_, j, err := s.load(ctx)
	if err != nil {
		return err
	}
	if j.Batch > m.Batch || j.Batch == m.Batch && !j.Gap {
		return nil
	}
	all := make(map[locate.EndpointKey]*locate.Record, len(records))
	for _, r := range records {
		if keep > 0 && m.At.Sub(r.Last) > keep {
			continue
		}
		r.Moves = r.Moves[:min(len(r.Moves), maxMoves)]
		all[r.Key()] = &r
	}
	restored := journal{Batch: m.Batch}
	if j.DeferredUntil.After(m.At) {
		restored.DeferredUntil = j.DeferredUntil
	}
	return s.save(ctx, restored, all)
}

func (s *Store) save(ctx context.Context, j journal, all map[locate.EndpointKey]*locate.Record) error {
	list := make([]*locate.Record, 0, len(all))
	for _, r := range all {
		list = append(list, r)
	}
	slices.SortFunc(list, orderKeys)
	j.Revision = locate.EndpointRevision
	j.Records = list
	body, err := json.Marshal(j)
	if err != nil {
		return fmt.Errorf("sightings: encode records: %w", err)
	}
	if len(body) > limit {
		return fmt.Errorf("sightings: records exceed the %d-byte read limit", limit)
	}
	if _, err := s.root.Write(ctx, file, body); err != nil {
		return fmt.Errorf("sightings: %w", err)
	}
	return nil
}

func orderKeys(a, b *locate.Record) int {
	return cmp.Or(cmp.Compare(a.MAC, b.MAC), cmp.Compare(a.IP, b.IP), cmp.Compare(a.Site, b.Site), cmp.Compare(a.VRF, b.VRF), cmp.Compare(a.Place.VLAN, b.Place.VLAN))
}

func recentFirst(a, b locate.Record) int { return cmp.Or(b.Last.Compare(a.Last), orderKeys(&a, &b)) }

func (s *Store) load(ctx context.Context) (map[locate.EndpointKey]*locate.Record, journal, error) {
	var j journal
	if s.root == nil {
		return nil, j, nil
	}
	err := s.root.ReadJSON(ctx, file, limit, &j)
	if err != nil && !errors.Is(err, nstore.ErrNotFound) {
		return nil, j, fmt.Errorf("sightings: %w", err)
	}
	if j.Revision > locate.EndpointRevision {
		return nil, j, fmt.Errorf("sightings: unknown endpoint revision %d: %w", j.Revision, ledger.ErrRebuildRequired)
	}
	if j.Batch != "" && j.Revision != locate.EndpointRevision {
		// Keep the cursor to guard against a stale writer. Only Restore may
		// certify that all older observations were replayed under the new rules.
		j.Gap = true
		j.Records = nil
	}
	out := make(map[locate.EndpointKey]*locate.Record, len(j.Records))
	for _, r := range j.Records {
		if r == nil {
			return nil, j, errors.New("sightings: null endpoint record")
		}
		out[r.Key()] = r
	}
	j.Records = nil
	return out, j, nil
}
