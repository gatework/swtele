package bootstrap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	nstore "github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/disk"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/store"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/vendors"
)

// OfflineEvidence binds one private read-only database to an independent output
// area. It has no live collector, credentials, current inventory or latest view.
type OfflineEvidence struct {
	name, path, root string
	loc              *time.Location
}

// OpenEvidence reads only settings. A legacy input is a database, never a
// settings directory or a writer root. SQLite VFS checks private permissions
// of the data and WAL files and binds the environment on every read.
func OpenEvidence(ctx context.Context, env nboot.Env, opts Settings, source string) (*OfflineEvidence, error) {
	env.App = App
	if !env.Managed() {
		return nil, nboot.FieldError("GATEWORK_HOME")
	}
	doc, err := opts.readSettings(ctx, env)
	if err != nil {
		return nil, err
	}
	cfg, profile, err := resolveSettings(ctx, env, opts, doc)
	if err != nil {
		return nil, err
	}
	if profile == nil {
		return nil, nboot.FieldError("environment")
	}
	paths := env.Paths(profile.Name)
	if source == "" {
		source = paths.Database()
		if err := nboot.CheckManagedPath(env.DataRoot(), source); err != nil {
			return nil, err
		}
	} else if !filepath.IsAbs(source) || filepath.Clean(source) != source {
		return nil, nboot.FieldError("source-db")
	}
	if err := nboot.CheckManagedPath(env.DataRoot(), paths.Recovery()); err != nil {
		return nil, err
	}
	return &OfflineEvidence{name: profile.Name, path: source, root: paths.Recovery(), loc: cfg.location()}, nil
}

// List orders immutable acquisitions by their recorded time.
func (e *OfflineEvidence) List(ctx context.Context, before string, limit int) ([]environment.BatchSummary, error) {
	return environment.ListBatches(ctx, e.path, e.ref(before), limit)
}

// Show validates only the acquisition headers. Verify checks the actual bytes.
func (e *OfflineEvidence) Show(ctx context.Context, id string) (environment.BatchSummary, error) {
	return environment.DescribeBatch(ctx, e.path, e.ref(id))
}

// RecoveryReport distinguishes verification from projection and never
// includes private input paths, device identifiers, commands or responses.
type RecoveryReport struct {
	CollectionID           string `json:"collection_id"`
	LedgerBatch            string `json:"ledger_batch,omitempty"`
	ProjectionStatus       string `json:"projection_status"`
	DryRun                 bool   `json:"dry_run"`
	LatestUpdated          bool   `json:"latest_updated"`
	Verified               bool   `json:"verified"`
	Selected               int    `json:"selected"`
	Complete               int    `json:"complete"`
	Partial                int    `json:"partial"`
	Failed                 int    `json:"failed"`
	Outputs                int    `json:"outputs"`
	VerifiedConfigurations int    `json:"verified_configurations"`
	Decoded                int    `json:"decoded"`
	Configured             int    `json:"configured"`
}

// ValidEvidenceID accepts a single opaque acquisition key, never a path.
func ValidEvidenceID(id string) bool { return acquisitionID.MatchString(id) }

var acquisitionID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$`)

// Verify checks command bodies and receipts without writing any files.
func (e *OfflineEvidence) Verify(ctx context.Context, id string) (RecoveryReport, error) {
	p, err := e.prepare(ctx, id)
	if err != nil {
		return RecoveryReport{}, err
	}
	if err := p.scan(ctx, nil); err != nil {
		return RecoveryReport{}, err
	}
	return p.report, nil
}

// Rebuild never writes through the source handle. A complete projection is
// published by renaming its private staging directory under a per-ID lock.
// A failed or canceled read leaves no visible batch. Never overwrite a
// previous recovery, even when the source database was replaced.
func (e *OfflineEvidence) Rebuild(ctx context.Context, id string, dryRun bool) (report RecoveryReport, err error) {
	p, err := e.prepare(ctx, id)
	if err != nil {
		return report, err
	}
	dest := filepath.Join(e.root, id)
	if !dryRun {
		if err := disk.PrepareDir(e.root); err != nil {
			return report, err
		}
		lock, lockErr := disk.Lock(ctx, dest+".lock", 0)
		if lockErr != nil {
			return report, lockErr
		}
		defer func() { err = errors.Join(err, lock.Close()) }()
	}
	if _, statErr := os.Lstat(dest); !errors.Is(statErr, fs.ErrNotExist) {
		if statErr != nil {
			return report, statErr
		}
		return report, fmt.Errorf("该采集已在隔离目录存在，拒绝覆盖: %w", fs.ErrExist)
	}
	if dryRun {
		if err := p.scan(ctx, nil); err != nil {
			return report, err
		}
		if p.report.Failed == p.report.Selected {
			return report, workflow.ErrNoCaptures
		}
		p.report.ProjectionStatus = "planned"
		p.report.DryRun = true
		return p.report, nil
	}
	stage, err := os.MkdirTemp(e.root, ".staging-")
	if err != nil {
		return report, err
	}
	defer func() {
		if stage != "" {
			err = errors.Join(err, os.RemoveAll(stage))
		}
	}()
	if err := p.project(ctx, stage, dest); err != nil {
		return report, err
	}
	body, err := json.Marshal(p.report)
	if err != nil {
		return report, err
	}
	if _, err = disk.WriteFile(ctx, filepath.Join(stage, "recovery.json"), body); err != nil {
		return report, err
	}
	if err := ctx.Err(); err != nil {
		return report, err
	}
	if err := os.Rename(stage, dest); err != nil {
		return report, err
	}
	stage = ""
	return p.report, disk.SyncDir(e.root)
}

func (e *OfflineEvidence) ref(id string) environment.CollectionRef {
	return environment.CollectionRef{Environment: e.name, Module: App, ID: id}
}

func (e *OfflineEvidence) prepare(ctx context.Context, id string) (*replayRound, error) {
	if !ValidEvidenceID(id) {
		return nil, nboot.FieldError("collection-id")
	}
	info, err := e.Show(ctx, id)
	if err != nil {
		return nil, err
	}
	at, err := time.Parse(time.RFC3339Nano, info.Finished)
	if err != nil || at.IsZero() || info.Members == 0 {
		return nil, environment.ErrReplayUnavailable
	}
	return newReplayRound(e, info, at), nil
}

func (p *replayRound) project(ctx context.Context, stage, dest string) error {
	dir := filepath.Join(stage, "collections", App)
	layout := store.CollectionLayout{Root: dir, Batches: filepath.Join(dir, "batches")}
	st, err := layout.Open(ctx, false)
	if err != nil {
		return err
	}
	p.source, err = Source(filepath.Join(dir, "raw"))
	if err != nil {
		return err
	}
	p.archive, err = openNativeConfigArchive(filepath.Join(stage, "configurations", App))
	if err != nil {
		return err
	}
	app := workflow.App{Inventory: p, Ledgers: st, Collector: p, Decoder: decoder{loc: p.input.loc}, OpenSource: Source,
		Now:         func() time.Time { return p.at },
		Dimensions:  func(platform string) []evidence.Dimension { return vendors.ProfileDimensions(platform, false) },
		StageInputs: func(ctx context.Context) (workflow.InputStage, error) { return st.StageInputs(ctx) },
		CommitCollection: func(_ context.Context, m *ledger.Manifest, devs []*swtele.Device) error {
			if len(devs) != p.report.Selected-p.report.Failed || len(m.Receipts) != p.report.Selected {
				return errors.New("重建结果与已核验的采集成员不一致")
			}
			m.CollectionID = p.report.CollectionID
			m.Source = filepath.Join(dest, "collections", App, "raw")
			return nil
		},
	}
	cr, ir, err := app.Collect(ctx, device.Selector{}, nil, workflow.CollectionEvents{})
	if err != nil {
		return err
	}
	_, manifest, err := st.Load(ctx, ir.Manifest.Batch)
	if err != nil {
		return err
	}
	if manifest.CollectionID != p.report.CollectionID || manifest.Batch == "" || manifest.Parent != "" || len(manifest.Receipts) != p.report.Selected || cr.BackedUp != p.report.VerifiedConfigurations {
		return errors.New("隔离台账回读校验失败")
	}
	// The workflow uses a local commit pointer inside the staging area.
	// Expose only the immutable batch, never even an isolated latest pointer.
	if err := os.Remove(nstore.LatestDir(dir)); err != nil {
		return err
	}
	p.report.LedgerBatch = manifest.Batch
	p.report.ProjectionStatus = "isolated"
	p.report.Decoded = ir.Decoded
	p.report.Configured = ir.Configured
	p.report.Partial = len(cr.Partial)
	p.report.Failed = len(cr.Failed)
	p.report.Complete = ir.Decoded - p.report.Partial
	return nil
}
