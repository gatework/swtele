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

	nstore "github.com/gatework/netops/store"

	"github.com/gatework/swtele"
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

// Record merges the sightings of batch, observed at at, and returns the
// endpoints that moved. Records unseen for longer than keep are dropped.
func (s *Store) Record(ctx context.Context, batch string, at time.Time, seen []locate.Sighting, keep time.Duration) ([]locate.Move, error) {
	if s.readOnly {
		return nil, fs.ErrPermission
	}
	lock, err := s.root.Lock(ctx, "sightings", 30*time.Second)
	if err != nil {
		return nil, fmt.Errorf("sightings: %w", err)
	}
	defer func() { _ = lock.Close() }()
	all, published, err := s.load(ctx)
	if err != nil {
		return nil, err
	}
	if !published {
		all = make(map[locate.EndpointKey]*locate.Record)
	}
	var moves []locate.Move
	changed := !published
	for _, x := range seen {
		if x.Confidence != "" && x.Confidence != locate.Exact && x.Confidence != locate.Shared {
			continue
		}
		if x.ObservedAt.IsZero() {
			// Callers of the legacy store can supply an explicit observation time for the round.
			x.ObservedAt = at
		}
		k := x.Key()
		r := all[k]
		if x.ObservedAt.IsZero() || r != nil && !x.ObservedAt.After(r.Last) {
			continue
		}
		changed = true
		if r == nil {
			r = new(locate.Record)
			all[k] = r
		}
		if r.Observe(x, batch) {
			moves = append(moves, locate.Move{IP: r.IP, MAC: r.MAC, From: r.Moves[0], To: r.Place})
			r.Moves = r.Moves[:min(len(r.Moves), maxMoves)]
		}
	}
	if keep > 0 {
		for k, r := range all {
			if at.Sub(r.Last) > keep {
				delete(all, k)
				changed = true
			}
		}
	}
	if !changed {
		return nil, nil
	}
	if err := s.save(ctx, all); err != nil {
		return nil, err
	}
	return moves, nil
}

// Find returns the records whose IP or MAC equals query (a MAC in any
// spelling is matched by its canonical form). A nil slice means the journal has
// not been published. An existing journal with no matches returns an empty slice.
func (s *Store) Find(ctx context.Context, ip, mac string) ([]locate.Record, error) {
	all, published, err := s.load(ctx)
	if err != nil || !published {
		return nil, err
	}
	if parsed, err := swtele.ParseMAC(mac); err == nil {
		mac = parsed.String()
	}
	out := []locate.Record{}
	for _, r := range all {
		if ip != "" && r.IP == ip || mac != "" && r.MAC == mac {
			out = append(out, *r)
		}
	}
	slices.SortFunc(out, recentFirst)
	return out, nil
}

// All returns every record, most recently seen first, or nil for an absent journal.
func (s *Store) All(ctx context.Context) ([]locate.Record, error) {
	all, published, err := s.load(ctx)
	if err != nil || !published {
		return nil, err
	}
	out := make([]locate.Record, 0, len(all))
	for _, r := range all {
		out = append(out, *r)
	}
	slices.SortFunc(out, recentFirst)
	return out, nil
}

func (s *Store) save(ctx context.Context, all map[locate.EndpointKey]*locate.Record) error {
	list := make([]*locate.Record, 0, len(all))
	for _, r := range all {
		list = append(list, r)
	}
	slices.SortFunc(list, orderKeys)
	body, err := json.Marshal(list)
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

func (s *Store) load(ctx context.Context) (map[locate.EndpointKey]*locate.Record, bool, error) {
	if s.root == nil {
		return nil, false, nil
	}
	var list []*locate.Record
	err := s.root.ReadJSON(ctx, file, limit, &list)
	if errors.Is(err, nstore.ErrNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("sightings: %w", err)
	}
	out := make(map[locate.EndpointKey]*locate.Record, len(list))
	for _, r := range list {
		if r == nil {
			return nil, false, errors.New("sightings: null endpoint record")
		}
		out[r.Key()] = r
	}
	return out, true, nil
}
