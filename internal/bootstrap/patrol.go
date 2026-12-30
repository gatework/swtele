package bootstrap

import (
	"cmp"
	"context"
	"errors"
	"time"

	"github.com/gatework/swtele/history"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
)

// PatrolRound couples the frozen decisions to the verified model and the
// original predecessor used by rate checks. Expired detail remains unavailable.
type PatrolRound struct {
	ID    string
	At    time.Time
	View  *workflow.View
	Risks []history.Risk
}

// Patrol selects both rounds from the same publication list. Only an omitted
// after selects the latest batch. A missing pin never substitutes another run.
func (a ArchiveReader) Patrol(ctx context.Context, before, after string) (PatrolRound, PatrolRound, error) {
	var left, right PatrolRound
	points, err := a.points(ctx)
	if err != nil || len(points) == 0 {
		return left, right, err
	}
	if after == "" {
		after = points[len(points)-1].ID
	}
	index := make(map[string]archivePoint, len(points))
	for _, p := range points {
		index[p.ID] = p
	}
	cache := patrolViews{archive: a, index: index, views: map[string]*workflow.View{}}
	left, err = cache.read(ctx, before)
	if err != nil {
		return left, right, err
	}
	right, err = cache.read(ctx, after)
	return left, right, err
}

type patrolViews struct {
	archive ArchiveReader
	index   map[string]archivePoint
	views   map[string]*workflow.View
}

func (c patrolViews) view(ctx context.Context, id string) (*workflow.View, error) {
	if !c.index[id].Detail {
		return nil, ledger.ErrNoBatch
	}
	if v := c.views[id]; v != nil {
		return v, nil
	}
	v, err := c.archive.view(ctx, c.index[id])
	if err == nil {
		c.views[id] = v
	}
	return v, err
}

func (c patrolViews) read(ctx context.Context, id string) (PatrolRound, error) {
	p := c.index[id]
	r := PatrolRound{ID: p.ID, At: p.At}
	v, err := c.view(ctx, id)
	if errors.Is(err, ledger.ErrNoBatch) {
		return r, nil
	}
	if err != nil {
		return r, err
	}
	r.View = v
	if !p.indexed {
		return r, nil
	}
	rows, err := c.archive.Risks(ctx, p.At, p.At.Add(time.Nanosecond))
	if err != nil {
		return r, err
	}
	for _, row := range rows {
		if row.Batch == p.ID {
			r.Risks = append(r.Risks, row)
		}
	}
	// Never invent a predecessor from the remaining history after rotation.
	previous := cmp.Or(v.Manifest.Parent, v.Manifest.Previous)
	if previous != "" && previous < id {
		prior, err := c.view(ctx, previous)
		if err != nil && !errors.Is(err, ledger.ErrNoBatch) {
			return r, err
		}
		if err == nil {
			r.View = v.WithPrevious(prior)
		}
	}
	return r, nil
}
