package bootstrap

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"strings"
	"time"

	"github.com/gatework/netops/assess"
	"github.com/gatework/netops/batch"
	nboot "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/job"
	"github.com/gatework/netops/notify"

	"github.com/gatework/swtele/adapter/observations"
	"github.com/gatework/swtele/adapter/sqlite"
	"github.com/gatework/swtele/adapter/store"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/overlay"
)

// ObservationSource names a Fabric or Wireless collection or command export. Paths are
// relative to the settings document and a latest link is resolved once per read.
type ObservationSource struct {
	CollectionID string       `yaml:"collection_id,omitempty"`
	Name         string       `yaml:"name"`
	Kind         overlay.Kind `yaml:"kind"`
	Path         string       `yaml:"path,omitempty"`
	Settings     string       `yaml:"settings,omitempty"`
	Executable   string       `yaml:"executable,omitempty"`
}

// ValidateSettings checks collection limits and observation sources without I/O.
func ValidateSettings(body []byte) error {
	var cfg Config
	if err := nboot.DecodeYAML(body, &cfg); err != nil {
		return err
	}
	return validateSettings(&cfg)
}

func validateSettings(cfg *Config) error {
	if cfg.Parallel < 0 || cfg.Parallel > batch.MaxWorkers {
		return errors.Join(nboot.ErrConfig, nboot.FieldError("parallel"))
	}
	if err := validateOperations(cfg); err != nil {
		return errors.Join(nboot.ErrConfig, err)
	}
	for _, setting := range []struct {
		field nboot.FieldError
		value string
	}{
		{"device_timeout", cfg.DeviceTimeout},
		{"ssh.login_timeout", cfg.SSH.LoginTimeout},
		{"ssh.command_timeout", cfg.SSH.CommandTimeout},
	} {
		if setting.value != "" {
			d, err := time.ParseDuration(setting.value)
			if err != nil || d <= 0 {
				return errors.Join(nboot.ErrConfig, setting.field)
			}
		}
	}
	if cfg.ObservationSkew < 0 {
		return errors.Join(nboot.ErrConfig, nboot.FieldError("observation_skew"))
	}
	seen := make(map[string]bool, len(cfg.ObservationSources))
	for _, src := range cfg.ObservationSources {
		if src.CollectionID != "" && (!validCollectionID(src.Kind, src.CollectionID) || src.Path != "" || src.Settings != "" || src.Executable != "") {
			return errors.Join(nboot.ErrConfig, nboot.FieldError("observation_sources"))
		}
		if strings.TrimSpace(src.Name) == "" || strings.TrimSpace(src.Path) != src.Path || strings.TrimSpace(src.Settings) != src.Settings || strings.TrimSpace(src.Executable) != src.Executable || src.Path != "" && (src.Settings != "" || src.Executable != "") || seen[src.Name] || src.Kind != overlay.Fabric && src.Kind != overlay.Wireless {
			return errors.Join(nboot.ErrConfig, nboot.FieldError("observation_sources"))
		}
		seen[src.Name] = true
	}
	return nil
}

// Validate operators' settings before opening a store or resolving any secrets.
func validateOperations(cfg *Config) error {
	p := cfg.retention()
	switch {
	case cfg.InventorySyncInterval < 0:
		return nboot.FieldError("inventory_sync_interval")
	case cfg.HistoryDays < 0:
		return nboot.FieldError("history_days")
	case cfg.RetentionBatches != nil && *cfg.RetentionBatches < 0:
		return nboot.FieldError("retention_batches")
	case cfg.TrunkLimit < 0:
		return nboot.FieldError("trunk_limit")
	case cfg.Timezone != nil && (*cfg.Timezone < -12 || *cfg.Timezone > 14):
		return nboot.FieldError("timezone")
	case p.DetailDays < 1 || p.SampleDays < 1 || p.DailyDays < p.SampleDays || p.EndpointDays < 1:
		return nboot.FieldError("history_retention")
	case cfg.SSH.Port < 0 || cfg.SSH.Port > 65535:
		return nboot.FieldError("ssh.port")
	case cfg.SSH.ConnectRetries < 0:
		return nboot.FieldError("ssh.connect_retries")
	}
	switch cfg.SSH.HostKeyPolicy {
	case "", "strict", "accept-new", "replace":
	default:
		return nboot.FieldError("ssh.host_key_policy")
	}
	if cfg.Schedule != "" {
		if _, err := job.ParseSpec(cfg.Schedule, time.UTC); err != nil {
			return nboot.FieldError("schedule")
		}
	}
	if w := cfg.Webhook; w != nil && w.URL != "" {
		if _, err := notify.NewWebhook(notify.WebhookOptions{URL: w.URL}); err != nil {
			return nboot.FieldError("webhook.url")
		}
		if w.MinSeverity != "" {
			if _, err := assess.ParseSeverity(w.MinSeverity); err != nil {
				return nboot.FieldError("webhook.min_severity")
			}
		}
	}
	return nil
}

// SetLocationPolicy pins the effective correlation settings for a new observation.
func (cfg Config) SetLocationPolicy(m *ledger.Manifest) {
	m.TrunkLimit = cmp.Or(cfg.TrunkLimit, 32)
	m.ObservationSkew = cmp.Or(cfg.ObservationSkew, 30*time.Minute)
}

func (r *Resources) freezeObservations(ctx context.Context, m *ledger.Manifest) error {
	// A scoped refresh carries the exact external evidence of its baseline.
	// A full collection stages freshly prepared sources through CollectionRound.
	parentID := m.ReplayedFrom
	if parentID == "" && m.Refreshed != nil {
		parentID = m.Parent
	}
	if parentID != "" {
		parent, err := r.App.Ledgers.Manifest(ctx, parentID)
		if err != nil {
			return err
		}
		sources, err := r.frozenSources(ctx, parent)
		if err != nil {
			return err
		}
		m.External, m.ExternalDigest, m.ObservationSkew = sources.body, parent.ExternalDigest, parent.ObservationSkew
		m.TrunkLimit = parent.TrunkLimit
		m.ExternalSources = sources.versions
		m.CollectionSources = parent.CollectionSources
		if m.ReplayedFrom == "" {
			for i := range m.CollectionSources {
				s := &m.CollectionSources[i]
				if s.Baseline == "" && (s.Status == "complete" || s.Status == "partial") {
					s.Baseline = parent.Batch
				}
			}
		}
		return nil
	}
	r.Config.SetLocationPolicy(m)
	if r.settings.NativeOnly || len(r.Config.ObservationSources) == 0 {
		return nil
	}
	return r.freezeConfiguredSources(ctx, m)
}

func (r *Resources) freezeConfiguredSources(ctx context.Context, m *ledger.Manifest) error {
	sources := make([]overlay.Snapshot, 0, len(r.Config.ObservationSources))
	for _, src := range r.Config.ObservationSources {
		if src.CollectionID != "" {
			selected := make(map[netip.Addr]device.Device, len(m.Index))
			for _, e := range m.Index {
				selected[e.Identity.Mgmt.Unmap()] = e.Identity
			}
			round := r.NewCollectionRound(nil, nil)
			rec := ledger.CollectionSource{Name: src.Name, Kind: string(src.Kind), CollectionID: src.CollectionID}
			round.consumeCollection(ctx, &rec, selected, time.Time{}, time.Now().UTC(), false, false)
			if rec.Status == "failed" {
				return fmt.Errorf("bootstrap: freeze observation source %s: %s", src.Name, rec.Reason)
			}
			m.CollectionSources = append(m.CollectionSources, rec)
			sources = append(sources, round.snapshots...)
			continue
		}
		if src.Path == "" {
			continue
		}
		snap, err := observations.Read(ctx, src.Kind, src.Name, src.Path)
		if err != nil {
			return fmt.Errorf("bootstrap: freeze observation source %s: %w", src.Name, err)
		}
		sources = append(sources, snap)
	}
	return stageObservations(m, sources)
}

func stageObservations(m *ledger.Manifest, sources []overlay.Snapshot) error {
	if len(sources) == 0 {
		return nil
	}
	body, err := json.Marshal(sources)
	if err != nil {
		return fmt.Errorf("bootstrap: encode external observations: %w", err)
	}
	m.ExternalSources, err = observations.SourceDigests(sources)
	if err != nil {
		return err
	}
	m.External = body
	return nil
}

// ReadObservationBatch uses the exact manifest's complete projection, falling
// back to its verified sidecar if SQLite has not indexed every source.
// The callbacks replace their output because a concurrent SQLite write can retry a read.
func (r *Resources) ReadObservationBatch(ctx context.Context, m ledger.Manifest, indexed func(*sql.DB) error, frozen func([]overlay.Snapshot) error) error {
	if m.ExternalDigest == "" && len(m.ExternalSources) == 0 {
		return frozen(nil)
	}
	var complete bool
	err := sqlite.Read(ctx, r.database(), func(db *sql.DB) error {
		var err error
		complete, err = observations.Projected(ctx, db, m)
		if err != nil || !complete {
			return err
		}
		return indexed(db)
	})
	if err == nil && complete {
		return nil
	}
	if ctx.Err() != nil {
		return fmt.Errorf("bootstrap: read external observations: %w", ctx.Err())
	}
	sources, readErr := r.frozenSources(ctx, m)
	if readErr != nil {
		return fmt.Errorf("bootstrap: batch %s external observation evidence unavailable: %w", m.Batch, errors.Join(err, readErr))
	}
	return frozen(sources.snapshots)
}

// readObservationID resolves the authoritative manifest when the caller has only
// the selected publication ID. A rotated file can still have a retained manifest.
func (r *Resources) readObservationID(ctx context.Context, batch string, indexed func(*sql.DB) error, frozen func([]overlay.Snapshot) error) error {
	if batch == "" {
		return frozen(nil)
	}
	m, err := r.PublicationManifest(ctx, batch)
	if err != nil {
		return err
	}
	return r.ReadObservationBatch(ctx, m, indexed, frozen)
}

// PublicationManifest resolves the exact batch even after its files have rotated.
func (r *Resources) PublicationManifest(ctx context.Context, batch string) (ledger.Manifest, error) {
	m, err := r.App.Ledgers.Manifest(ctx, batch)
	if !errors.Is(err, ledger.ErrNoBatch) && !errors.Is(err, ledger.ErrRebuildRequired) {
		return m, err
	}
	points, err := sqlite.BatchPoints(ctx, r.database())
	if err != nil {
		return m, err
	}
	p, ok := points[batch]
	if !ok {
		return m, fmt.Errorf("%w: %s", ledger.ErrNoBatch, batch)
	}
	return sqlite.LoadBatchManifest(ctx, r.database(), p)
}

type frozenObservationBatch struct {
	body      []byte
	snapshots []overlay.Snapshot
	versions  map[string]evidence.Digest
}

func (r *Resources) frozenSources(ctx context.Context, m ledger.Manifest) (frozenObservationBatch, error) {
	var batch frozenObservationBatch
	body, err := store.ReadExternal(ctx, r.Data, m)
	if err != nil || m.ExternalDigest == "" {
		return batch, err
	}
	var snaps []overlay.Snapshot
	if err := json.Unmarshal(body, &snaps); err != nil {
		return batch, fmt.Errorf("bootstrap: decode frozen external observations: %w", err)
	}
	refs, err := observations.SourceDigests(snaps)
	if err != nil {
		return batch, err
	}
	if len(snaps) == 0 || len(m.ExternalSources) != 0 && !maps.Equal(refs, m.ExternalSources) {
		return batch, fmt.Errorf("bootstrap: batch %s external source list mismatch", m.Batch)
	}
	return frozenObservationBatch{body: body, snapshots: snaps, versions: refs}, nil
}
