package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/gatework/swtele/history"
)

// Counts returns the current number of retained rows for each history class.
func (h *History) Counts(ctx context.Context) (history.PruneResult, error) {
	var out history.PruneResult
	err := h.db.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM hist_batch WHERE detail=1), (SELECT count(*) FROM hist_sample),
		(SELECT count(*) FROM hist_day), (SELECT count(*) FROM hist_change),(SELECT count(*) FROM hist_gap),
		(SELECT count(*) FROM hist_risk), (SELECT count(*) FROM hist_endpoint)`).Scan(
		&out.Details, &out.Samples, &out.Daily, &out.Changes, &out.Gaps, &out.Risks, &out.Endpoints)
	return out, storageError("count retained history", err)
}

// Prune applies independent retention to the four storage classes. A compact
// publication checkpoint survives detail expiry so backfill stays idempotent.
func (h *History) Prune(ctx context.Context, now time.Time, p history.Retention, preview bool) (history.PruneResult, error) {
	var out history.PruneResult
	if p == (history.Retention{}) {
		p = history.DefaultRetention()
	}
	if p.DetailDays < 1 || p.SampleDays < 1 || p.DailyDays < p.SampleDays || p.EndpointDays < 1 {
		return out, errors.New("sqlite: invalid history retention")
	}
	err := h.transaction(ctx, preview, func(tx *sql.Tx) error {
		detail := now.UTC().AddDate(0, 0, -p.DetailDays).UnixNano()
		// Close and remove whole UTC days so an open bucket is always
		// reconstructible if a sample arrives out of order.
		raw := now.UTC().AddDate(0, 0, -p.SampleDays).Truncate(24 * time.Hour).UnixNano()
		daily := now.UTC().AddDate(0, 0, -p.DailyDays).Truncate(24 * time.Hour).UnixNano()
		endpoint := now.UTC().AddDate(0, 0, -p.EndpointDays).UnixNano()
		for _, op := range []struct {
			q   string
			cut int64
			n   *int64
		}{
			{"SELECT count(*) FROM hist_batch WHERE detail=1 AND at<?", detail, &out.Details},
			{"SELECT count(*) FROM hist_sample WHERE sampled<?", raw, &out.Samples},
			{"SELECT count(*) FROM hist_day WHERE day<?", daily, &out.Daily},
			{"SELECT count(*) FROM hist_change WHERE at<?", daily, &out.Changes},
			{"SELECT count(*) FROM hist_gap WHERE at<?", daily, &out.Gaps},
			{"SELECT count(*) FROM hist_risk WHERE at<?", daily, &out.Risks},
			{"SELECT count(*) FROM hist_endpoint WHERE sampled<?", endpoint, &out.Endpoints},
		} {
			if err := tx.QueryRowContext(ctx, op.q, op.cut).Scan(op.n); err != nil {
				return storageError("count expired history", err)
			}
		}
		if preview {
			return nil
		}
		if out.Details > 0 {
			if err := expireDetails(ctx, tx, detail); err != nil {
				return err
			}
		}
		if out.Daily > 0 {
			if err := carryCounterBaseline(ctx, tx, daily); err != nil {
				return err
			}
		}
		for _, op := range []struct {
			q   string
			cut int64
		}{
			{"UPDATE hist_day SET sealed=1 WHERE day<? AND sealed=0", raw},
			{"DELETE FROM hist_sample WHERE sampled<?", raw},
			{"DELETE FROM hist_day WHERE day<?", daily},
			{"DELETE FROM hist_change WHERE at<?", daily},
			{"DELETE FROM hist_gap WHERE at<?", daily},
			{expireMetricClocks("hist_metric_gap"), daily},
			{expireMetricClocks("hist_metric_clock"), daily},
			{"DELETE FROM hist_risk WHERE at<?", daily},
			{"DELETE FROM hist_endpoint WHERE sampled<?", endpoint},
		} {
			if _, err := tx.ExecContext(ctx, op.q, op.cut); err != nil {
				return storageError("expire history", err)
			}
		}
		if out.Daily > 0 || out.Samples > 0 {
			return releaseIdentities(ctx, tx)
		}
		return nil
	})
	return out, err
}

func expireDetails(ctx context.Context, tx *sql.Tx, detail int64) error {
	if err := preserveExpiringAssets(ctx, tx, detail); err != nil {
		return err
	}
	for _, q := range []string{
		"DELETE FROM hist_member WHERE batch IN(SELECT batch FROM hist_batch WHERE detail=1 AND at<?)",
		"UPDATE hist_batch SET detail=0, manifest=NULL, receipts=NULL WHERE detail=1 AND at<?",
	} {
		if _, err := tx.ExecContext(ctx, q, detail); err != nil {
			return storageError("expire batch facts", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM hist_device WHERE NOT EXISTS(SELECT 1 FROM hist_member WHERE device=hist_device.id);
DELETE FROM hist_route_set WHERE NOT EXISTS(SELECT 1 FROM hist_route_table WHERE routes=hist_route_set.id);
DELETE FROM hist_table WHERE NOT EXISTS(SELECT 1 FROM hist_member WHERE arp=hist_table.id) AND NOT EXISTS(SELECT 1 FROM hist_member WHERE fdb=hist_table.id)`); err != nil {
		return storageError("release unreferenced tables", err)
	}
	return nil
}

// Preserve the last clock on each side of the coverage boundary while any
// bucket can use the carry. A late import preceding that clock cannot restore
// a broken interval. Drop both clocks once the generation has no daily rows.
func expireMetricClocks(table string) string {
	return `DELETE FROM ` + table + ` AS c WHERE c.at<?1 AND (
      EXISTS(SELECT 1 FROM ` + table + ` n WHERE n.metric=c.metric AND n.host=c.host AND n.generation=c.generation AND n.at>c.at AND n.at<?1)
      OR NOT EXISTS(SELECT 1 FROM hist_day d WHERE d.metric=c.metric AND d.host=c.host AND d.generation=c.generation))`
}

// Carry the original counter interval into the earliest retained day.
func carryCounterBaseline(ctx context.Context, tx *sql.Tx, daily int64) error {
	_, err := tx.ExecContext(ctx, `WITH boundary AS (
       SELECT metric,host,generation,port_key,min(day) AS first FROM hist_day WHERE day>=? GROUP BY metric,host,generation,port_key
     ) UPDATE hist_day AS d SET carry=`+priorSummary+`
       WHERE (d.metric,d.host,d.generation,d.port_key,d.day) IN (SELECT * FROM boundary)`, daily)
	return storageError("retain counter baseline", err)
}

func releaseIdentities(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM hist_identity WHERE NOT EXISTS(SELECT 1 FROM hist_day WHERE identity=hist_identity.id)
             AND NOT EXISTS(SELECT 1 FROM hist_sample WHERE identity=hist_identity.id)`)
	return storageError("release sampling identities", err)
}
