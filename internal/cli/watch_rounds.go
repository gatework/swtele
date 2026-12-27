package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/job"
)

// The scheduler treats history failures as warnings. A completed CLI
// receipt must also say whether that round was saved.
type watchHistory struct {
	job.History
	err error
}

func (h *watchHistory) Record(ctx context.Context, run job.Run) error {
	h.err = h.History.Record(ctx, run)
	if h.err != nil {
		h.err = failure.Wrap(failure.CodeStorage, "保存巡检回执", h.err)
	}
	return h.err
}

func (h *watchHistory) receipt(run job.Run) job.Run {
	if h.err == nil {
		return run
	}
	if run.Status == job.StatusSucceeded {
		run.Status = job.StatusFailed
	}
	if !slices.Contains(run.Codes, failure.CodeStorage) {
		run.Codes = append(slices.Clip(run.Codes), failure.CodeStorage)
	}
	if run.Summary != "" {
		run.Summary += "，"
	}
	run.Summary += "巡检回执保存失败"
	return run
}

const watchReceiptLimit = 200

type watchPublication struct {
	LedgerBatch      string `json:"ledger_batch,omitempty"`
	CollectionID     string `json:"collection_id,omitempty"`
	ProjectionStatus string `json:"projection_status,omitempty"`
}

type watchReceipt struct {
	job.Run
	watchPublication
}

type watchReport struct {
	Omitted  int            `json:"omitted_receipts,omitempty"`
	Rounds   int            `json:"rounds"`
	Failed   int            `json:"failed"`
	Receipts []watchReceipt `json:"receipts"`
}

// Run the same scheduled job immediately, then serially at its native schedule.
// RunNow persists each receipt before proceeding to the next interval.
func (a *app) watchRounds(ctx context.Context, count int, spec job.Spec, runNow func(context.Context) (job.Run, error)) (err error) {
	report := watchReport{Receipts: []watchReceipt{}}
	var firstFailure error
	defer func() {
		if report.Failed != 0 {
			err = errors.Join(err, fmt.Errorf("巡检失败：%d/%d 轮", report.Failed, report.Rounds), firstFailure)
		}
		// A cancelled interval must not erase the receipts already returned by RunNow.
		if a.json && report.Rounds > 0 {
			err = errors.Join(err, a.invocation.WriteResult(report, nil))
		}
	}()
	for report.Rounds < count {
		if err := ctx.Err(); err != nil {
			return err
		}
		run, cause := runNow(ctx)
		// Keep the first failure inspectable without printing arbitrary
		// collector text when the command eventually returns.
		if cause != nil {
			cause = collectionDiagnostic(failure.Wrap(failure.Primary(cause), "巡检", cause))
		}
		report.Rounds++
		if run.Status == job.StatusFailed {
			report.Failed++
			if firstFailure == nil {
				firstFailure = cause
			}
		}
		if a.json {
			if len(report.Receipts) == watchReceiptLimit {
				report.Receipts = slices.Delete(report.Receipts, 0, 1)
				report.Omitted++
			}
			report.Receipts = append(report.Receipts, watchReceipt{Run: run, watchPublication: a.lastWatch})
		} else if _, err := fmt.Fprintln(ncli.CheckedWriter(a.out()), run.Status, run.Summary); err != nil {
			return errors.Join(ctx.Err(), cause, fmt.Errorf("输出巡检结果：%w", err))
		}
		if run.Status == job.StatusCancelled {
			return errors.Join(ctx.Err(), cause)
		}
		if report.Rounds < count {
			if err := waitWatchSchedule(ctx, spec); err != nil {
				return err
			}
		}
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
