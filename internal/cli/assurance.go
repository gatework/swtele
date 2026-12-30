package cli

import (
	"context"
	"fmt"
	"time"

	"github.com/gatework/swtele/alert"
	"github.com/gatework/swtele/diagnosis"
	"github.com/gatework/swtele/internal/workflow"
)

func (a *app) decisionTime() time.Time {
	if a.env.Now != nil {
		return a.env.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *session) review(as []workflow.DeviceAssessment) (*workflow.Review, error) {
	return s.v.ReviewIssues(s.r.EnvironmentName(), s.r.Priority, as)
}

// A pinned ledger is independent of today's maintenance windows and outbox.
func (a *app) decisionInputs(ctx context.Context, s *session) (alert.Snapshot, time.Time, error) {
	if a.batch != "" {
		return alert.Snapshot{}, s.v.Ledger.At, nil
	}
	if s.r.Alerts == nil {
		return alert.Snapshot{}, a.decisionTime(), nil
	}
	snap, err := alert.Load(ctx, s.r.Alerts, s.r.Config.Alerts.Mode != "active")
	if err != nil {
		return alert.Snapshot{}, time.Time{}, fmt.Errorf("读取静默及告警状态：%w", err)
	}
	return snap, a.decisionTime(), nil
}

type decisionPreview struct {
	rows     []alert.Record
	snapshot alert.Snapshot
	now      time.Time
}

func (a *app) previewIssues(ctx context.Context, s *session, r *workflow.Review) (decisionPreview, error) {
	snap, now, err := a.decisionInputs(ctx, s)
	if err != nil {
		return decisionPreview{}, err
	}
	if a.batch != "" {
		if err := s.replayLinks(ctx, r); err != nil {
			return decisionPreview{}, err
		}
	} else if err := s.continueLinks(ctx, r, snap); err != nil {
		return decisionPreview{}, err
	}
	round := r.Round(alert.Snapshot{}, s.v.Ledger.Batch, s.v.Ledger.At, now, s.r.Config.Alerts.Reminders)
	return decisionPreview{rows: alert.Evaluate(snap, round), snapshot: snap, now: now}, nil
}

func (a *app) diagnosticIssues(ctx context.Context, s *session, review *workflow.Review) ([]diagnosis.Issue, error) {
	preview, err := a.previewIssues(ctx, s, review)
	if err != nil {
		return nil, err
	}
	out := make([]diagnosis.Issue, 0, len(preview.rows))
	for _, x := range preview.rows {
		ranked := review.Ranked[review.Index[x.Key]]
		out = append(out, diagnosis.Issue{
			Key: x.Key, ObservedAt: x.ObservedAt,
			Finding: ranked.Finding, Rank: ranked.Rank, Silenced: x.SilenceID != "",
		})
	}
	return out, nil
}

func (s *session) previousReview(ctx context.Context) (*workflow.Review, error) {
	prev, err := s.r.App.PreviousView(ctx, s.v)
	if err != nil {
		return nil, err
	}
	past := &session{v: prev, r: s.r}
	for _, d := range s.devs {
		if p := prev.Ledger.ByMgmt(d.Identity.Mgmt); p != nil {
			past.devs = append(past.devs, p)
		}
	}
	as, err := past.assess(ctx)
	if err != nil {
		return nil, err
	}
	review, err := past.review(as)
	if err != nil {
		return nil, err
	}
	if err := past.replayLinks(ctx, review); err != nil {
		return nil, err
	}
	return review, nil
}

// Carry only observed link evidence across a mode change. Reminder clocks,
// notification reservations and maintenance decisions stay in their own mode.
func (s *session) continueLinks(ctx context.Context, review *workflow.Review, snap alert.Snapshot) error {
	review.RetainOutages(snap)
	if s.r.Alerts == nil {
		return nil
	}
	other := s.r.Config.Alerts.Mode == "active"
	// A read immediately after changing mode may still point at the last
	// batch of the other mode. A new watch has already advanced one batch.
	if err := s.restoreLinks(ctx, review, s.v.Ledger.Batch, other); err != nil {
		return err
	}
	if s.v.Prev != nil {
		return s.restoreLinks(ctx, review, s.v.Prev.Batch, other)
	}
	return nil
}

// Replay only evidence archived for this exact batch. A later change in
// notification mode must not erase the physical history of a link.
func (s *session) replayLinks(ctx context.Context, r *workflow.Review) error {
	if s.r.Alerts == nil {
		return nil
	}
	for _, passive := range []bool{false, true} {
		if err := s.restoreLinks(ctx, r, s.v.Ledger.Batch, passive); err != nil {
			return err
		}
	}
	return nil
}

func (s *session) restoreLinks(ctx context.Context, r *workflow.Review, batch string, passive bool) error {
	if batch == "" {
		return nil
	}
	links, err := s.r.Alerts.ObservedLinks(ctx, batch, passive)
	if err != nil {
		return fmt.Errorf("读取批次链路证据：%w", err)
	}
	r.RetainOutages(alert.Snapshot{Active: links})
	return nil
}
