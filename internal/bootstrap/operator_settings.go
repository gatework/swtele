package bootstrap

import (
	"cmp"
	"context"
	"path/filepath"

	nboot "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/cli/settings"
)

// A module settings file can name a different network from the suite server.
// Discard the entire document in that case, including its relative data paths.
func (s Settings) readSettings(ctx context.Context, env nboot.Env) (nboot.SettingsFile, error) {
	doc, err := env.ReadSettings(ctx, s.Path, s.Disabled)
	if err != nil || !s.BoundEnvironment || doc.Path == "" {
		return doc, err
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
func DescribeSettings(ctx context.Context, env nboot.Env, opts Settings) (settings.Locations, error) {
	doc, err := opts.readSettings(ctx, env)
	if err != nil {
		return settings.Locations{}, err
	}
	cfg, profile, err := resolveSettings(ctx, env, opts, doc)
	if err != nil {
		return settings.Locations{}, err
	}
	return settings.DescribeResolved(env, doc, profile, nboot.ResolvePath(cfg.Inventory, filepath.Dir(doc.Path), env.Home)), nil
}
