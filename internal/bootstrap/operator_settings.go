package bootstrap

import (
	"cmp"
	"context"
	"fmt"
	"path/filepath"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cli/settings"
)

// A module settings file can name a different network from the suite server.
// Discard the entire document in that case, including its relative data paths.
func (s Settings) readSettings(ctx context.Context, env nboot.Env) (nboot.SettingsFile, error) {
	doc, err := env.ReadSettings(ctx, s.Path, s.Disabled)
	if err != nil {
		return doc, err
	}
	return s.boundDocument(doc)
}

func (s Settings) boundDocument(doc nboot.SettingsFile) (nboot.SettingsFile, error) {
	if !s.BoundEnvironment || doc.Path == "" {
		return doc, nil
	}
	var cfg Config
	if err := nboot.DecodeYAML(doc.Body, &cfg); err != nil {
		return nboot.SettingsFile{}, nboot.ErrConfig
	}
	if cfg.Environment != "" && cfg.Environment != cmp.Or(s.Environment, "default") {
		return nboot.SettingsFile{}, nil
	}
	return doc, nil
}

// DescribeSettings resolves the active service settings without opening device or archive I/O.
func DescribeSettings(ctx context.Context, env nboot.Env, opts Settings, doc nboot.SettingsFile) (settings.Locations, error) {
	doc, err := opts.boundDocument(doc)
	if err != nil {
		return settings.Locations{}, err
	}
	cfg, profile, err := resolveSettings(ctx, env, opts, doc)
	if err != nil {
		return settings.Locations{}, err
	}
	base := filepath.Dir(doc.Path)
	if cfg.Priority != "" {
		var probe Resources
		if err := probe.loadPriority(ctx, nboot.ResolvePath(cfg.Priority, base, env.Home)); err != nil {
			return settings.Locations{}, fmt.Errorf("%w: %w", nboot.ErrConfig, err)
		}
	}
	loc := settings.DescribeResolved(env, doc, profile, nboot.ResolvePath(cfg.Inventory, base, env.Home))
	loc.ToolDir = dataDirectory(env, cfg, profile, base)
	if cfg.DataDir != "" {
		loc.ToolDirSource = "settings.data_dir"
	}
	if loc.ToolDir == "" {
		return settings.Locations{}, ErrNoDataDir
	}
	return loc, nil
}
