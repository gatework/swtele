package bootstrap

import (
	"errors"
	"path/filepath"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/swtele/adapter/store"
)

func (r *Resources) paths() nboot.ModulePaths {
	return r.boot.Paths(r.boot.EnvironmentName(r.Environment))
}

func (r *Resources) collections() store.CollectionLayout {
	layout := store.CollectionLayout{Root: r.Data}
	if r.boot.Managed() {
		layout.Batches = r.paths().Batches()
	}
	return layout
}

func (r *Resources) configurationArchive() string {
	if r.boot.Managed() {
		return r.paths().Configurations()
	}
	return filepath.Join(r.Data, "configurations")
}

// JobsDir returns the directory containing watch receipts in a managed layout.
func (r *Resources) JobsDir() string {
	if r.boot.Managed() {
		return r.paths().Jobs()
	}
	return ""
}

// Check references before any store opens or a producer can start. An
// explicitly configured producer binary is still verified by build identity.
func checkManagedSettings(env nboot.Env, cfg Config, path string) error {
	switch {
	case cfg.DataDir != "":
		return nboot.FieldError("data_dir")
	case cfg.EventsFile != "":
		return nboot.FieldError("events_file")
	case cfg.Environment != "":
		return nboot.FieldError("environment")
	case cfg.Netdisco != nil && cfg.Netdisco.CacheDirectory != "":
		return nboot.FieldError("netdisco.cache_directory")
	}
	resolve := func(p string) string {
		return nboot.ResolvePath(p, filepath.Dir(path), env.Home)
	}
	if cfg.SSH.KnownHosts != "" {
		if _, err := env.ManagedKnownHosts(resolve(cfg.SSH.KnownHosts)); err != nil {
			return err
		}
	}
	for _, p := range []string{cfg.Inventory, cfg.Priority, cfg.Policy, cfg.Lifecycle, cfg.OUIFile} {
		if p != "" {
			if err := env.CheckConfigPath(resolve(p)); err != nil {
				return err
			}
		}
	}
	if cfg.Configs != "" {
		if err := env.CheckPath(resolve(cfg.Configs)); err != nil {
			return err
		}
	}
	for _, src := range cfg.ObservationSources {
		if src.Path != "" {
			if err := env.CheckPath(resolve(src.Path)); err != nil {
				return err
			}
		}
		if src.Settings != "" {
			if err := env.CheckConfigPath(resolve(src.Settings)); err != nil {
				return err
			}
		}
	}
	return nil
}

// ValidateDocument resolves imported references at their installation location.
func ValidateDocument(env nboot.Env, doc nboot.SettingsFile) error {
	if !env.Managed() {
		return ValidateSettings(doc.Body)
	}
	if err := nboot.CheckModuleSettings(doc.Body); err != nil {
		return errors.Join(nboot.ErrConfig, err)
	}
	var cfg Config
	if err := nboot.DecodeYAML(doc.Body, &cfg); err != nil {
		return err
	}
	if err := checkManagedSettings(env, cfg, env.ConfigPath()); err != nil {
		return errors.Join(nboot.ErrConfig, err)
	}
	return validateSettings(&cfg)
}

func (r *Resources) bindStorePaths() error {
	if !r.boot.Managed() {
		return nil
	}
	r.EventsFile = filepath.Join(r.paths().Events(), "events.jsonl")
	for _, path := range []string{
		r.EventsFile,
		filepath.Join(r.Data, "raw"),
		filepath.Join(r.Data, "sources"),
		filepath.Join(r.paths().Observations(), "sightings"),
	} {
		if err := r.boot.CheckPath(path); err != nil {
			return err
		}
	}
	return nil
}
