package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/gatework/swtele/alert"
)

// AlertHealth describes the latest watch round and the current live delivery
// queue. Queued routes are counted individually, unlike incident decisions.
type AlertHealth struct {
	DatabaseBytes int64             `json:"database_bytes"`
	Last          *WatchSummary     `json:"last_watch,omitempty"`
	Pending       int               `json:"pending_routes"`
	Failed        int               `json:"failed_routes"`
	InFlight      int               `json:"in_flight_routes"`
	Expired       int               `json:"expired_leases"`
	Retention     *RetentionPreview `json:"retention_preview,omitempty"`
}

// WatchSummary never carries incident text, a destination or an actor.
type WatchSummary struct {
	Batch        string    `json:"batch"`
	At           time.Time `json:"decided_at"`
	Passive      bool      `json:"passive"`
	Raw          int       `json:"observations"`
	Independent  int       `json:"independent"`
	Grouped      int       `json:"grouped"`
	Inhibited    int       `json:"inhibited"`
	FoldFraction float64   `json:"fold_fraction"`
	Repeated     int       `json:"repeated"`
	SilenceHits  int       `json:"silence_hits"`
	Resolved     int       `json:"resolved"`
}

// RetentionPreview estimates logical payload sizes for whole rounds older
// than Cutoff. It confers no deletion authority and predicts no disk savings.
type RetentionPreview struct {
	Cutoff          time.Time `json:"cutoff"`
	Rounds          int       `json:"rounds"`
	DecisionBytes   int64     `json:"decision_bytes"`
	ProofBytes      int64     `json:"proof_bytes"`
	Silences        int       `json:"silences"`
	Cancellations   int       `json:"cancellations"`
	Hits            int       `json:"hits"`
	ActiveBytes     int64     `json:"active_bytes"`
	OutboxBytes     int64     `json:"outbox_bytes"`
	AuditBytes      int64     `json:"audit_bytes"`
	Older           int       `json:"older_rounds"`
	Protected       int       `json:"protected_older_rounds"`
	HistoricalBytes int64     `json:"unreferenced_older_decision_bytes"`
}

// InspectAlerts reads an existing environment through the stable read-only
// VFS. Full archive accounting is opt-in because it scans decision history.
func InspectAlerts(ctx context.Context, root string, now, cutoff time.Time, retained []string) (AlertHealth, error) {
	empty := func() AlertHealth {
		if cutoff.IsZero() {
			return AlertHealth{}
		}
		return AlertHealth{Retention: &RetentionPreview{Cutoff: cutoff}}
	}
	report := empty()
	err := Read(ctx, root, func(db *sql.DB) error {
		report = empty() // A concurrent commit can cause a generation retry.
		var exists bool
		const size = `SELECT page_count*page_size, EXISTS(SELECT 1 FROM sqlite_schema
 WHERE type='table' AND name='alert_round') FROM pragma_page_count,pragma_page_size`
		if err := db.QueryRowContext(ctx, size).Scan(&report.DatabaseBytes, &exists); err != nil || !exists {
			return storageError("inspect environment size", err)
		}
		const queue = `SELECT count(*),count(*) FILTER (WHERE attempts>0 AND lease=''),
 count(*) FILTER (WHERE lease<>'' AND until>?1), count(*) FILTER (WHERE lease<>'' AND until<=?1)
 FROM alert_outbox WHERE status='pending'`
		if err := db.QueryRowContext(ctx, queue, now.UnixNano()).Scan(&report.Pending, &report.Failed, &report.InFlight, &report.Expired); err != nil {
			return storageError("inspect pending notifications", err)
		}
		if err := report.lastRound(ctx, db); err != nil {
			return err
		}
		if report.Retention != nil {
			return report.Retention.inspect(ctx, db, retained)
		}
		return nil
	})
	if err != nil {
		return AlertHealth{}, err
	}
	return report, nil
}

// Look up the newest publication in each namespace using alert_publication.
// Prefer active decisions over passive ones for the same publication.
func (r *AlertHealth) lastRound(ctx context.Context, db *sql.DB) error {
	const last = `WITH latest AS (
 SELECT * FROM (SELECT batch,passive,published,decided FROM alert_round WHERE passive=0 ORDER BY published DESC,rowid DESC LIMIT 1)
 UNION ALL
 SELECT * FROM (SELECT batch,passive,published,decided FROM alert_round WHERE passive=1 ORDER BY published DESC,rowid DESC LIMIT 1)
)
SELECT batch,passive,decided FROM latest ORDER BY published DESC,passive LIMIT 1`
	var s WatchSummary
	var at int64
	err := db.QueryRowContext(ctx, last).Scan(&s.Batch, &s.Passive, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return storageError("inspect latest decision", err)
	}
	s.At = time.Unix(0, at).UTC()
	// Hits are unique per silence, batch and key across modes. Include
	// later queue suppressions and avoid losing hits from a passive replay.
	const summary = `WITH records AS (
 SELECT CAST(decision AS TEXT)->>'$.state' AS state,
        CAST(decision AS TEXT)->>'$.disposition' AS disposition
 FROM alert_observation WHERE batch=? AND passive=?
)
SELECT count(*),count(*) FILTER (WHERE state=?),count(*) FILTER (WHERE disposition=?),
 count(*) FILTER (WHERE disposition=?),count(*) FILTER (WHERE disposition=?),
 (SELECT count(*) FROM alert_hit WHERE batch=?) FROM records`
	err = db.QueryRowContext(ctx, summary, s.Batch, s.Passive, alert.Resolved, alert.Grouped, alert.Inhibited, alert.Repeat, s.Batch).
		Scan(&s.Raw, &s.Resolved, &s.Grouped, &s.Inhibited, &s.Repeated, &s.SilenceHits)
	if err != nil {
		return storageError("summarize watch decisions", err)
	}
	s.Raw -= s.Resolved
	s.Independent = s.Raw - s.Grouped - s.Inhibited
	if s.Raw > 0 {
		s.FoldFraction = float64(s.Grouped+s.Inhibited) / float64(s.Raw)
	}
	r.Last = &s
	return nil
}

// Protect entire rounds if any observation supports a live incident, audit,
// delivery history or proof. Keep both modes' heads and retained publications.
// Only individual value lengths are read, including for private audit fields.
func (p *RetentionPreview) inspect(ctx context.Context, db *sql.DB, retained []string) error {
	const audit = `SELECT count(*),coalesce(sum(length(request)),0),
 (SELECT count(*) FROM alert_cancel),(SELECT count(*) FROM alert_hit),
 (SELECT coalesce(sum(length(CAST(actor AS BLOB))+length(CAST(reason AS BLOB))),0) FROM alert_cancel),
 (SELECT coalesce(sum(length(proof)),0) FROM alert_link_proof),
 (SELECT coalesce(sum(length(CAST(decision AS BLOB))+coalesce(length(proof),0)),0) FROM alert_active),
 (SELECT coalesce(sum(length(CAST(id||route||batch||key||priority||status||lease AS BLOB))),0) FROM alert_outbox),
 (SELECT coalesce(sum(length(CAST(silence||batch||key AS BLOB))),0) FROM alert_hit) FROM alert_silence`
	var cancellationBytes, hitBytes int64
	err := db.QueryRowContext(ctx, audit).Scan(&p.Silences, &p.AuditBytes, &p.Cancellations, &p.Hits, &cancellationBytes,
		&p.ProofBytes, &p.ActiveBytes, &p.OutboxBytes, &hitBytes)
	if err != nil {
		return storageError("measure alert audit", err)
	}
	p.AuditBytes += cancellationBytes + hitBytes
	held := make(map[string]bool, len(retained))
	for _, batch := range retained {
		held[batch] = true
	}
	// Preserve archived checkpoints in the very same database generation
	// as their decision rows, even if the file archive has already rotated.
	if present, err := checkHistorySchema(ctx, db); err != nil {
		return err
	} else if present {
		err = eachAlertRow(ctx, db, func(row *sql.Rows) error {
			var batch string
			if err := row.Scan(&batch); err != nil {
				return storageError("read retained publication", err)
			}
			held[batch] = true
			return nil
		}, "SELECT batch FROM hist_batch")
		if err != nil {
			return err
		}
	}
	const history = `WITH referenced AS (
 SELECT batch FROM alert_hit UNION SELECT batch FROM alert_outbox UNION SELECT batch FROM alert_link_proof
 UNION SELECT batch FROM alert_round WHERE published IN (SELECT max(published) FROM alert_round GROUP BY passive)
)
SELECT r.batch,r.decided,r.batch IN (SELECT batch FROM referenced) OR count(a.key)>0,
 coalesce(sum(length(o.decision)),0)
 FROM alert_round r LEFT JOIN alert_observation o USING(batch,passive)
 LEFT JOIN alert_active a ON a.key=o.key AND a.passive=o.passive
 GROUP BY r.batch,r.passive`
	return eachAlertRow(ctx, db, func(row *sql.Rows) error {
		var batch string
		var at, size int64
		var referenced bool
		if err := row.Scan(&batch, &at, &referenced, &size); err != nil {
			return storageError("scan alert capacity", err)
		}
		p.Rounds++
		p.DecisionBytes += size
		if at < p.Cutoff.UnixNano() {
			p.Older++
			if referenced || held[batch] {
				p.Protected++
			} else {
				p.HistoricalBytes += size
			}
		}
		return nil
	}, history)
}
