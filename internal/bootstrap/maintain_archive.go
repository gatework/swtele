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

	"github.com/gatework/netops/v2/evidence"
	nstore "github.com/gatework/netops/v2/store"
	"github.com/gatework/swtele/adapter/observations"
	"github.com/gatework/swtele/adapter/sqlite"
	"github.com/gatework/swtele/adapter/store"
	"github.com/gatework/swtele/history"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/metrics"
)

// ArchiveRetention resolves independent retention periods.
func (r *Resources) ArchiveRetention() history.Retention {
	return r.Config.retention()
}

func (cfg Config) retention() history.Retention {
	p := cfg.HistoryRetention
	d := history.DefaultRetention()
	return history.Retention{DetailDays: cmp.Or(p.DetailDays, d.DetailDays), SampleDays: cmp.Or(p.SampleDays, d.SampleDays), DailyDays: cmp.Or(p.DailyDays, d.DailyDays), EndpointDays: cmp.Or(p.EndpointDays, cfg.HistoryDays, d.EndpointDays)}
}

// BackfillHistory indexes unprojected retained batches in publication order.
func (r *Resources) BackfillHistory(ctx context.Context) (history.BackfillResult, error) {
	var result history.BackfillResult
	err := r.writeArchive(ctx, func(h *sqlite.History, _ *sql.DB) error {
		var err error
		result, _, err = r.syncArchive(ctx, h, false)
		return err
	})
	if err == nil {
		err = r.repairJournal(ctx)
	}
	return result, err
}

// PruneHistory indexes pending batches before pruning their file and SQLite evidence.
func (r *Resources) PruneHistory(ctx context.Context, now time.Time, preview bool) (history.PruneResult, error) {
	var out history.PruneResult
	p := r.ArchiveRetention()
	st, ok := r.App.Ledgers.(*store.Store)
	if !ok {
		return out, errors.New("bootstrap: cannot prune non-file ledger")
	}
	apply := func(h *sqlite.History, db *sql.DB) error {
		backfill, retained, err := r.syncArchive(ctx, h, preview)
		if err != nil {
			return err
		}
		files, err := pruneVerified(ctx, st, h, retained, r.App.Retain, preview)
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
		ids, err := st.BatchesContext(ctx)
		if err != nil {
			return err
		}
		release, err := sqlite.ExpiredLedgerHolds(ctx, db, ids)
		if err != nil {
			return err
		}
		if err := updateHolds(ctx, r.database(), nil, release); err != nil {
			return err
		}
		return withPublications(ctx, db, &out.ExternalPublications, func() error {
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
	err := sqlite.ReadHistory(ctx, r.database(), func(h *sqlite.History) error { ran = true; return apply(h, nil) })
	if err == nil && !ran {
		err = apply(nil, nil)
	}
	if err == nil {
		err = sqlite.Read(ctx, r.database(), func(db *sql.DB) error {
			return withPublications(ctx, db, &out.ExternalPublications, func() error {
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
	rows, err := r.archiveEndpointRows(ctx, v, "", "", time.Time{})
	if err != nil {
		return err
	}
	return r.projectArchive(ctx, h, v, parent, "backfill", rows)
}

func (r *Resources) repairArchive(ctx context.Context, h *sqlite.History, byID map[string]archivePoint, preview bool, result *history.BackfillResult) error {
	if h == nil {
		return nil
	}
	pending, err := h.PendingEndpoints(ctx)
	if err != nil {
		return err
	}
	if !preview && len(pending) > 0 {
		if err := r.addPendingDetails(ctx, byID, pending); err != nil {
			return err
		}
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
			if err := h.RestoreAttachmentTimes(ctx, p.ID, v.Ledger); err != nil {
				return err
			}
			now := time.Now
			if r.App.Now != nil {
				now = r.App.Now
			}
			cutoff := now().UTC().AddDate(0, 0, -r.ArchiveRetention().EndpointDays)
			sightings, err := r.archiveEndpointRows(ctx, v, "", "", cutoff)
			if err != nil {
				return err
			}
			if err := h.RepairEndpoints(ctx, id, sightings); err != nil {
				return err
			}
		}
		result.Repaired++
		if byID[id].file {
			result.Skipped--
		}
	}
	return nil
}

func (r *Resources) addPendingDetails(ctx context.Context, byID map[string]archivePoint, pending []string) error {
	// Older files may have rotated while an obsolete endpoint projection
	// still has retained SQLite detail.
	missing := make([]string, 0, len(pending))
	for _, id := range pending {
		if _, ok := byID[id]; !ok {
			missing = append(missing, id)
		}
	}
	points, err := sqlite.SelectedBatchPoints(ctx, r.database(), missing)
	if err != nil {
		return err
	}
	for id, p := range points {
		byID[id] = archivePoint{BatchPoint: p, indexed: true}
	}
	return nil
}

func (r *Resources) configureArchive(readOnly bool) error {
	if readOnly {
		return nil
	}
	body, err := json.Marshal(r.Policy)
	if err != nil {
		return fmt.Errorf("bootstrap: freeze risk policy: %w", err)
	}
	r.App.PublishedPolicy = body
	r.App.FreezeExternal = r.freezeObservations
	r.App.ProjectEndpoints = func(ctx context.Context, v *workflow.View) ([]locate.Sighting, error) {
		return r.archiveEndpointRows(ctx, v, "", "", time.Time{})
	}
	r.App.ArchivePublished = func(ctx context.Context, v *workflow.View, rows []locate.Sighting) error {
		m := v.Manifest
		previous := cmp.Or(m.Parent, m.Previous)
		if previous == "" {
			var err error
			previous, err = r.App.Ledgers.PreviousContext(ctx, m.Batch)
			if err != nil {
				return err
			}
		}
		parent := v.ComparisonBase()
		if previous == "" || parent == nil || parent.Manifest.Batch != previous {
			parent = nil
			if previous != "" {
				var err error
				parent, err = r.archiveParent(ctx, previous)
				if err != nil && !errors.Is(err, ledger.ErrNoBatch) {
					return err
				}
			}
		}
		return r.writeArchive(ctx, func(h *sqlite.History, _ *sql.DB) error {
			return r.projectArchive(ctx, h, v, parent, "publication", rows)
		})
	}
	return nil
}

func (r *Resources) archiveParent(ctx context.Context, id string) (*workflow.View, error) {
	v, err := r.App.Open(ctx, id, false)
	if !errors.Is(err, ledger.ErrNoBatch) {
		return v, err
	}
	points, err := sqlite.SelectedBatchPoints(ctx, r.database(), []string{id})
	if err != nil {
		return nil, err
	}
	if p, ok := points[id]; ok && p.Detail {
		return r.Archive().view(ctx, archivePoint{BatchPoint: p})
	}
	return nil, ledger.ErrNoBatch
}

func (r *Resources) projectArchive(ctx context.Context, h *sqlite.History, v, parent *workflow.View, source string, rows []locate.Sighting) error {
	m := v.Manifest
	acquire := collectionHolds(m, "swtele_ledger", m.Batch)
	release := collectionHolds(m, "swtele_pending", m.CollectionID)
	// Imported ledgers have no native acquisition transaction. Protect their
	// external sources before reading them and keep them held if indexing fails.
	if m.CollectionID == "" {
		if err := updateHolds(ctx, r.database(), acquire, nil); err != nil {
			return err
		}
		acquire = nil
	}
	if v.Manifest.ExternalDigest != "" || len(v.Manifest.ExternalSources) != 0 {
		if err := r.restoreArchiveSources(ctx, v.Manifest); err != nil {
			return err
		}
	}
	snap := metrics.From(v.Ledger.Batch, v.Ledger.At, v.Ledger.Devices())
	projection, err := workflow.ProjectArchive(ctx, v, parent, r.Policy, source, snap, workflow.AssessmentOptions{Lifecycle: r.Lifecycle, Logger: r.Logger})
	if err != nil {
		return err
	}
	projection.Sightings = rows
	return h.PutWithHolds(ctx, projection, acquire, release)
}

func (r *Resources) writeArchive(ctx context.Context, action func(*sqlite.History, *sql.DB) error) (err error) {
	db, err := sqlite.OpenWriter(ctx, r.database())
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	h, err := sqlite.NewHistory(ctx, db)
	if err != nil {
		return err
	}
	return action(h, db)
}

// pruneVerified restricts the deletion set to the exact publications whose
// archived detail we can reproduce. PruneArchived rechecks their manifest
// digests under the writer lock, rejecting newly eligible files on a race.
func pruneVerified(ctx context.Context, st *store.Store, h *sqlite.History, files []archivePoint, keep int, preview bool) (int, error) {
	if keep <= 0 || len(files) <= keep {
		return 0, nil
	}
	expired := files[:len(files)-keep]
	verified := make(map[string]evidence.Digest, len(expired))
	for _, p := range expired {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		if preview && !p.indexed {
			// A preview cannot install the projection. Verify the inputs that
			// would be used to create it, without opening a writable database.
			if _, _, err := st.Load(ctx, p.ID); err != nil {
				return 0, err
			}
		} else if err := h.VerifyDetail(ctx, p.BatchPoint); err != nil {
			return 0, err
		}
		verified[p.ID] = p.Digest
	}
	return st.PruneArchived(ctx, keep, preview, verified)
}

// syncArchive returns the retained files in publication order.
func (r *Resources) syncArchive(ctx context.Context, h *sqlite.History, preview bool) (history.BackfillResult, []archivePoint, error) {
	var result history.BackfillResult
	points, err := r.Archive().maintenancePoints(ctx)
	if err != nil {
		return result, nil, err
	}
	var files []archivePoint
	byID := map[string]archivePoint{}
	prior := ""
	for _, p := range points {
		if err := ctx.Err(); err != nil {
			return result, nil, err
		}
		byID[p.ID] = p
		if p.indexed {
			if h == nil {
				// A concurrent publisher initialized history after preview
				// selected a file-only read. Never project against a nil handle.
				return result, nil, sqlite.ErrGenerationChanged
			}
			if p.file {
				if err := h.VerifyPublication(ctx, p.BatchPoint); err != nil {
					return result, nil, err
				}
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
		if p.file {
			files = append(files, p)
		}
		prior = p.ID
	}
	if err := r.repairArchive(ctx, h, byID, preview, &result); err != nil {
		return result, nil, err
	}
	return result, files, nil
}

// restoreArchiveSources replays only the digest-checked sidecar frozen with this batch.
// Source discovery and collection remain with the observation producer.
func (r *Resources) restoreArchiveSources(ctx context.Context, m ledger.Manifest) error {
	sources, err := r.frozenSources(ctx, m)
	if errors.Is(err, nstore.ErrNotFound) || errors.Is(err, fs.ErrNotExist) {
		// A rotated ledger may still have its complete set of source versions.
		var complete bool
		err = sqlite.Read(ctx, r.database(), func(db *sql.DB) error {
			var err error
			complete, err = observations.Projected(ctx, db, m)
			return err
		})
		if err != nil {
			return err
		}
		if !complete {
			return fmt.Errorf("bootstrap: missing frozen external observations for batch %s", m.Batch)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("bootstrap: read frozen sources: %w", err)
	}
	db, err := sqlite.OpenWriter(ctx, r.database())
	if err != nil {
		return err
	}
	defer db.Close()
	if err := observations.Init(ctx, db); err != nil {
		return err
	}
	return observations.SaveBatchSources(ctx, db, m.Batch, m.At, sources.snapshots)
}
