package cli

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/gatework/netops/job"
)

type watchReport struct {
	Rounds   int       `json:"rounds"`
	Failed   int       `json:"failed"`
	Receipts []job.Run `json:"receipts"`
}

// Run the same scheduled job immediately, then serially at its native schedule.
// RunNow persists each receipt before proceeding to the next interval.
func (a *app) watchRounds(ctx context.Context, count int, j job.Job, s *job.Scheduler) error {
	var report watchReport
	for report.Rounds < count {
		if err := ctx.Err(); err != nil {
			return err
		}
		run := s.RunNow(ctx, j)
		report.Receipts = append(report.Receipts, run)
		report.Rounds++
		if run.Status == job.StatusFailed {
			report.Failed++
		}
		if !a.json {
			fmt.Fprintln(a.out(), run.Status, run.Summary)
		}
		if report.Rounds < count {
			if err := waitWatchSchedule(ctx, j.Spec); err != nil {
				return err
			}
		}
	}
	if a.json {
		if err := a.invocation.WriteResult(report, nil); err != nil {
			return err
		}
	}
	if report.Failed != 0 {
		return fmt.Errorf("巡检失败：%d/%d 轮", report.Failed, report.Rounds)
	}
	return ctx.Err()
}

func waitWatchSchedule(ctx context.Context, spec job.Spec) error {
	next := spec.Next(time.Now())
	if next.IsZero() {
		return errors.New("计划中没有下一次巡检时间")
	}
	timer := time.NewTimer(time.Until(next))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
