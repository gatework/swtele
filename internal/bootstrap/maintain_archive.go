package bootstrap

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"time"

	"github.com/gatework/netops/evidence"
	nstore "github.com/gatework/netops/store"
	"github.com/gatework/swtele/overlay"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/observations"
	"github.com/gatework/swtele/adapter/sqlite"
	"github.com/gatework/swtele/adapter/store"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/metrics"
	"github.com/gatework/swtele/topology"
)

// ArchiveRetention resolves independent retention periods.
func (r *Resources) ArchiveRetention() workflow.Retention {
	p := r.Config.HistoryRetention
	d := workflow.DefaultRetention()
	return workflow.Retention{DetailDays: cmp.Or(p.DetailDays, d.DetailDays), SampleDays: cmp.Or(p.SampleDays, d.SampleDays), DailyDays: cmp.Or(p.DailyDays, d.DailyDays), EndpointDays: cmp.Or(p.EndpointDays, d.EndpointDays)}
}

// BackfillHistory indexes unprojected retained publications in chronological order.
func (r *Resources) BackfillHistory(ctx context.Context) (workflow.BackfillResult, error) {
	var result workflow.BackfillResult
	err := r.writeArchive(ctx, func(h *sqlite.History, _ *sql.DB) error {
		var err error
		result, _, err = r.syncArchive(ctx, h, false)
		return err
	})
	return result, err
}

// PruneHistory indexes pending batches before pruning their file and SQLite evidence.
func (r *Resources) PruneHistory(ctx context.Context, now time.Time, preview bool) (workflow.PruneResult, error) {
	var out workflow.PruneResult
	p := r.ArchiveRetention()
	st, ok := r.App.Ledgers.(*store.Store)
	if !ok {
		return out, errors.New("bootstrap: cannot prune non-file ledger")
	}
	apply := func(h *sqlite.History, db *sql.DB) error {
		backfill, indexed, err := r.syncArchive(ctx, h, preview)
		if err != nil {
			return err
		}
		files, err := st.PruneArchived(ctx, r.App.Retain, preview, indexed)
		if err != nil {
			return err
		}
		if h != nil {
			out, err = h.Prune(ctx, now, p, preview)
			if err != nil {
				return err
			}
		}
		out.BackfillBatches, out.FileBatches = backfill.Indexed+backfill.Repaired, files
		if db == nil {
			return nil
		}
		return withPublications(ctx, db, func() error {
			out.ExternalPublications, err = observations.PrunePublications(ctx, db, now.UTC().AddDate(0, 0, -p.DetailDays), preview)
			return err
		})
	}
	if !preview {
		err := r.writeArchive(ctx, apply)
		return out, err
	}
	// Preview uses read-only generations, including installations that have no archive yet.
	var ran bool
	err := sqlite.ReadHistory(ctx, r.Data, func(h *sqlite.History) error { ran = true; return apply(h, nil) })
	if err == nil && !ran {
		err = apply(nil, nil)
	}
	if err == nil {
		err = sqlite.Read(ctx, r.Data, func(db *sql.DB) error {
			return withPublications(ctx, db, func() error {
				var e error
				out.ExternalPublications, e = observations.PrunePublications(ctx, db, now.UTC().AddDate(0, 0, -p.DetailDays), true)
				return e
			})
		})
	}
	if err != nil {
		return out, fmt.Errorf("bootstrap: preview archive retention: %w", err)
	}
	return out, nil
}

func (r *Resources) backfillPoint(ctx context.Context, h *sqlite.History, p archivePoint, byID map[string]archivePoint, prior string) error {
	v, err := r.Archive().view(ctx, p)
	if err != nil {
		return err
	}
	var parent *workflow.View
	if pp, ok := byID[cmp.Or(v.Manifest.Parent, v.Manifest.Previous, prior)]; ok && pp.Detail {
		parent, err = r.Archive().view(ctx, pp)
		if err != nil {
			return err
		}
	}
	return r.projectArchive(ctx, h, v, parent, "backfill")
}

func (r *Resources) repairArchive(ctx context.Context, h *sqlite.History, byID map[string]archivePoint, preview bool, result *workflow.BackfillResult) error {
	if h != nil {
		pending, err := h.PendingEndpoints(ctx)
		if err != nil {
			return err
		}
		for _, id := range pending {
			if !preview {
				p, ok := byID[id]
				if !ok || !p.Detail {
					continue
				}
				v, err := r.Archive().view(ctx, p)
				if err != nil {
					return err
				}
				sightings := workflow.ArchiveSightings(v)
				if err := h.RepairEndpoints(ctx, id, sightings); err != nil {
					return err
				}
			}
			result.Repaired++
			if byID[id].file {
				result.Skipped--
			}
		}
	}
	return nil
}

func (r *Resources) configureArchive(readOnly bool) error {
	p := r.ArchiveRetention()
	if p.DetailDays < 1 || p.SampleDays < 1 || p.DailyDays < p.SampleDays || p.EndpointDays < 1 {
		return errors.New("history_retention: invalid retention periods")
	}
	if readOnly {
		return nil
	}
	body, err := json.Marshal(r.Policy)
	if err != nil {
		return fmt.Errorf("bootstrap: freeze risk policy: %w", err)
	}
	r.App.PublishedPolicy = body
	record := r.App.RecordAssets
	r.App.RecordAssets = func(ctx context.Context, m ledger.Manifest, devs []*swtele.Device) error {
		if err := record(ctx, m, devs); err != nil {
			return err
		}
		previous, err := r.App.Ledgers.Previous(m.Batch)
		if err != nil {
			return err
		}
		previous = cmp.Or(m.Parent, m.Previous, previous)
		var parent *workflow.View
		if previous != "" {
			parent, err = r.archiveParent(ctx, previous)
			if err != nil && !errors.Is(err, ledger.ErrNoBatch) {
				return err
			}
		}
		l := ledger.New(m.Batch, m.At, devs)
		v := &workflow.View{Ledger: l, Manifest: m, Graph: topology.Build(l)}
		return r.writeArchive(ctx, func(h *sqlite.History, _ *sql.DB) error { return r.projectArchive(ctx, h, v, parent, "publication") })
	}
	return nil
}

func (r *Resources) archiveParent(ctx context.Context, id string) (*workflow.View, error) {
	v, err := r.App.Open(ctx, id, false)
	if !errors.Is(err, ledger.ErrNoBatch) {
		return v, err
	}
	points, err := sqlite.BatchPoints(ctx, r.Data)
	if err != nil {
		return nil, err
	}
	if p, ok := points[id]; ok && p.Detail {
		return r.Archive().view(ctx, archivePoint{BatchPoint: p})
	}
	return nil, ledger.ErrNoBatch
}

func (r *Resources) projectArchive(ctx context.Context, h *sqlite.History, v, parent *workflow.View, source string) error {
	if v.Manifest.ExternalDigest != "" {
		if err := r.restoreArchiveSources(ctx, v.Manifest); err != nil {
			return err
		}
	}
	snap := metrics.From(v.Ledger.Batch, v.Ledger.At, v.Ledger.Devices())
	projection, err := workflow.ProjectArchive(ctx, v, parent, r.Policy, source, snap)
	if err != nil {
		return err
	}
	return h.Put(ctx, projection)
}

func (r *Resources) writeArchive(ctx context.Context, action func(*sqlite.History, *sql.DB) error) error {
	db, err := sqlite.OpenWriter(ctx, r.Data)
	if err != nil {
		return err
	}
	defer db.Close()
	h, err := sqlite.NewHistory(ctx, db)
	if err != nil {
		return err
	}
	return action(h, db)
}

func (r *Resources) syncArchive(ctx context.Context, h *sqlite.History, preview bool) (workflow.BackfillResult, map[string]bool, error) {
	var result workflow.BackfillResult
	points, err := r.Archive().points(ctx)
	if err != nil {
		return result, nil, err
	}
	done := map[string]bool{}
	byID := map[string]archivePoint{}
	prior := ""
	for _, p := range points {
		if err := ctx.Err(); err != nil {
			return result, nil, err
		}
		byID[p.ID] = p
		if p.indexed {
			if p.file {
				result.Skipped++
			}
		} else {
			if !preview {
				if err := r.backfillPoint(ctx, h, p, byID, prior); err != nil {
					return result, nil, err
				}
			}
			result.Indexed++
		}
		done[p.ID] = true
		prior = p.ID
	}
	if err := r.repairArchive(ctx, h, byID, preview, &result); err != nil {
		return result, nil, err
	}
	return result, done, nil
}

// restoreArchiveSources replays only the digest-checked sidecar frozen with this batch.
// Source discovery and collection remain with the observation producer.
func (r *Resources) restoreArchiveSources(ctx context.Context, m ledger.Manifest) error {
	dir, err := nstore.OpenExisting(r.Data)
	if err != nil {
		return fmt.Errorf("bootstrap: open frozen evidence: %w", err)
	}
	body, err := dir.Read(ctx, "ledger/"+m.Batch+"/external.json", 256<<20)
	if errors.Is(err, nstore.ErrNotFound) || errors.Is(err, fs.ErrNotExist) {
		// A rotated file ledger can still own durable SQLite publications.
		var n int
		err = sqlite.Read(ctx, r.Data, func(db *sql.DB) error {
			return withPublications(ctx, db, func() error {
				return db.QueryRowContext(ctx, "SELECT count(*) FROM observation_publications WHERE batch=?", m.Batch).Scan(&n)
			})
		})
		if err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("bootstrap: missing frozen external observations for batch %s", m.Batch)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("bootstrap: read frozen sources: %w", err)
	}
	if evidence.DigestOf(body) != m.ExternalDigest {
		return fmt.Errorf("bootstrap: external snapshot digest mismatch for %s", m.Batch)
	}
	var snapshots []overlay.Snapshot
	if err := json.Unmarshal(body, &snapshots); err != nil {
		return fmt.Errorf("bootstrap: decode external snapshots: %w", err)
	}
	db, err := sqlite.OpenWriter(ctx, r.Data)
	if err != nil {
		return err
	}
	defer db.Close()
	if err := observations.Init(ctx, db); err != nil {
		return err
	}
	for _, snap := range snapshots {
		if err := observations.SaveBatch(ctx, db, m.Batch, m.At, snap); err != nil {
			return err
		}
	}
	return nil
}
