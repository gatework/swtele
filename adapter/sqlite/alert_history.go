package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/gatework/swtele/alert"
)

// Decisions returns the live decision when both the rehearsal and live
// watch processed this batch. A recorded round can have no findings.
func (a Alerts) Decisions(ctx context.Context, batch string) (alert.Decisions, error) {
	const query = `WITH chosen AS (
 SELECT batch,decided,passive FROM alert_round WHERE batch=? ORDER BY passive LIMIT 1
)
SELECT r.decided,r.passive,o.decision FROM chosen r
 LEFT JOIN alert_observation o USING(batch,passive) ORDER BY o.rowid`
	var result alert.Decisions
	err := a.read(ctx, "alert_round", func(db *sql.DB) error {
		result = alert.Decisions{}
		return eachAlertRow(ctx, db, func(row *sql.Rows) error {
			var at int64
			var raw []byte
			if err := row.Scan(&at, &result.Passive, &raw); err != nil {
				return storageError("scan watch decision", err)
			}
			result.At = time.Unix(0, at).UTC()
			if raw == nil {
				return nil
			}
			var rec alert.Record
			if err := json.Unmarshal(raw, &rec); err != nil {
				return storageError("read watch decision", err)
			}
			result.Records = append(result.Records, rec)
			return nil
		}, query, batch)
	})
	if err != nil {
		return alert.Decisions{}, err
	}
	return result, nil
}
