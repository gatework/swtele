package bootstrap

import (
	"context"
	"errors"
	"io/fs"
	"time"

	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
)

// SituationRounds shares one publication index for comparison, trends and
// subsequent evidence. Recent publications never replace a selected round.
type SituationRounds struct {
	Selection     patrol.Selection
	Before, After PatrolRound
	History       []*workflow.View
	Recent        []*workflow.View
}

// Situation selects regular runtime receipts or an explicit pair. A lone
// publication is usable for coverage only, never for proving a change.
func (r *Resources) Situation(ctx context.Context, before, after string, now time.Time) (SituationRounds, error) {
	q := patrol.Query{Layout: r.boot, Module: "swtele", Environment: r.EnvironmentName(), Profile: r.Environment, Path: r.database(), Now: now, Before: before, After: after}
	sel, err := patrol.SelectRounds(ctx, q, 5)
	out := SituationRounds{Selection: sel}
	if err != nil {
		return out, err
	}
	a := r.Archive()
	points, err := a.points(ctx)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, ledger.ErrNoBatch) {
		err = nil
	}
	if err != nil {
		return out, err
	}
	s := &out.Selection
	if len(points) == 0 {
		s.Gaps = append(s.Gaps, "ledger_unavailable")
		return out, nil
	}
	index := make(map[string]archivePoint, len(points))
	for _, p := range points {
		index[p.ID] = p
	}
	c := patrolViews{archive: a, index: index, views: map[string]*workflow.View{}}
	id := s.Query.After
	if id == "" {
		if len(s.Rounds) > 0 {
			id = s.Rounds[0].Ledger
		} else {
			id = points[len(points)-1].ID
		}
	}
	out.After, err = c.read(ctx, id)
	if err != nil {
		return out, err
	}
	if out.After.View == nil {
		s.Gaps = append(s.Gaps, "ledger_unavailable")
		return out, nil
	}
	if len(s.Rounds) > 0 && !receiptMatchesView(out.After.View, s.Rounds[0]) {
		s.Gaps = append(s.Gaps, "ledger_receipt_mismatch")
		out.After = PatrolRound{}
		return out, nil
	}
	if s.Query.Before != "" {
		out.Before, err = c.read(ctx, s.Query.Before)
		if err != nil {
			return out, err
		}
		if out.Before.View == nil || s.Query.Scheduled && !receiptMatchesView(out.Before.View, s.Query.BeforeRound) {
			out.Before = PatrolRound{}
			s.Gaps = append(s.Gaps, "baseline_unavailable")
		}
	}
	if after != "" {
		return out, nil
	}
	err = out.loadSupplement(ctx, c, points, id)
	return out, err
}

func (out *SituationRounds) loadSupplement(ctx context.Context, c patrolViews, points []archivePoint, id string) error {
	s := &out.Selection
	for _, round := range s.Rounds[:s.Continuous] {
		v, err := c.view(ctx, round.Ledger)
		if err != nil && !errors.Is(err, ledger.ErrNoBatch) {
			return err
		}
		if !receiptMatchesView(v, round) {
			s.Gaps = append(s.Gaps, "trend_round_unavailable")
			break
		}
		out.History = append(out.History, v)
	}
	const recentLimit = 5
	for i := len(points) - 1; i >= 0 && points[i].ID != id; i-- {
		if len(points)-1-i >= recentLimit {
			s.Gaps = append(s.Gaps, "recent_truncated")
			break
		}
		v, err := c.view(ctx, points[i].ID)
		if errors.Is(err, ledger.ErrNoBatch) {
			s.Gaps = append(s.Gaps, "recent_unavailable")
			continue
		}
		if err != nil {
			return err
		}
		out.Recent = append(out.Recent, v)
	}
	return nil
}

func receiptMatchesView(v *workflow.View, r patrol.Round) bool {
	return v != nil && v.Ledger.Batch == r.Ledger && r.Collection != "" && v.Manifest.CollectionID == r.Collection
}
