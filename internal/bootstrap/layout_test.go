package bootstrap

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/swtele/adapter/sqlite"
)

func TestManagedStorage(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	home := t.TempDir()
	root := filepath.Join(home, "portable")
	env := nboot.Env{App: App, Home: home, Environ: map[string]string{"GATEWORK_HOME": root, "GATEWORK_ENVIRONMENT": "lab"}}
	base := filepath.Join(root, "environments", "lab")
	config := filepath.Join(base, "config")
	if err := os.MkdirAll(config, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "gatework.yml"), []byte("layout_version: 4\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(config, "environment.yml"), []byte("freshness: {runtime: 10m}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	r, err := LoadSettings(ctx, env, Settings{Offline: true, ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(base, "data")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read created storage: %v", err)
	}
	for label, pair := range map[string][2]string{
		"trust":          {r.Config.SSH.KnownHosts, "config/known_hosts"},
		"collections":    {r.Data, "data/collections/swtele"},
		"configurations": {r.configurationArchive(), "data/configurations/swtele"},
		"jobs":           {r.JobsDir(), "data/jobs/swtele"},
		"events":         {r.EventsFile, "data/events/swtele/events.jsonl"},
		"database":       {r.database(), "data/environment.sqlite"},
		"cache":          {r.Environment.CacheDir, "cache/shared"},
	} {
		if pair[0] != filepath.Join(base, pair[1]) {
			t.Errorf("%s: got %s", label, pair[0])
		}
	}
	r, err = LoadSettings(ctx, env, Settings{Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	st, err := r.collections().Open(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	batch, err := st.Save(ctx, time.Unix(100, 0), "fixture", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"data/collections/swtele/batches/" + batch.Batch + "/manifest.json", "data/collections/swtele/latest", "data/observations/swtele"} {
		if _, err := os.Stat(filepath.Join(base, name)); err != nil {
			t.Fatal(err)
		}
	}
	db, err := sqlite.OpenWriter(ctx, r.database())
	if err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	newRoot := filepath.Join(home, "moved")
	if err = os.Rename(root, newRoot); err != nil {
		t.Fatal(err)
	}
	env.Environ["GATEWORK_HOME"] = newRoot
	moved, err := LoadSettings(ctx, env, Settings{Offline: true, ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := moved.App.Ledgers.Latest(ctx); err != nil || got != batch.Batch {
		t.Fatalf("latest after move: %q, %v", got, err)
	}
	db, err = sqlite.OpenWriter(ctx, moved.database())
	if err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("old root recreated: %v", err)
	}
}

func TestManagedSettingsRejectLegacyOverrides(t *testing.T) {
	t.Parallel()
	for _, field := range []string{"parallel", "device_timeout", "data_dir", "events_file", "environment", "inventory", "policy", "ssh.known_hosts"} {
		t.Run(field, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			env := nboot.Env{App: App, Home: root, Environ: map[string]string{"GATEWORK_HOME": root}}
			if err := os.MkdirAll(env.ConfigDir(), 0700); err != nil {
				t.Fatal(err)
			}
			body := field + ": /outside\n"
			if field == "ssh.known_hosts" {
				body = "ssh:\n  known_hosts: /outside\n"
			}
			if err := os.WriteFile(env.ConfigPath(), []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
			if err := ValidateDocument(env, nboot.SettingsFile{Body: []byte(body)}); !errors.Is(err, nboot.ErrConfig) {
				t.Fatalf("invalid import accepted: %v", err)
			}
			if _, err := Load(t.Context(), env, ""); !errors.Is(err, nboot.ErrConfig) {
				t.Fatalf("expected configuration error, got %v", err)
			}
			if _, err := os.Stat(filepath.Join(env.EnvironmentDir(""), "data")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("created data: %v", err)
			}
		})
	}
}

func TestManagedRawDirectoryRejectsSymlinkBeforeOpeningStores(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	env := nboot.Env{App: App, Home: root, Environ: map[string]string{"GATEWORK_HOME": root}}
	paths := env.Paths("")
	if err := os.MkdirAll(paths.Collections(), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(paths.Collections(), "raw")); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(t.Context(), env, ""); !errors.Is(err, nboot.ErrConfig) {
		t.Fatalf("unexpected symlink result: %v", err)
	}
	if _, err := os.Stat(paths.Observations()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("opened observation store: %v", err)
	}
}

func TestManagedSSHWithoutSharedProfile(t *testing.T) {
	t.Parallel()
	env := nboot.Env{App: App, Environ: map[string]string{"GATEWORK_HOME": t.TempDir()}}
	doc := nboot.SettingsFile{Path: env.ConfigPath(), Body: []byte("ssh: {host_key_policy: accept-new}")}
	cfg, profile, err := resolveSettings(t.Context(), env, Settings{}, doc)
	if err != nil || profile != nil || cfg.SSH.KnownHosts != filepath.Join(env.ConfigDir(), "known_hosts") {
		t.Fatalf("standalone profile %v, trust %q, error %v", profile, cfg.SSH.KnownHosts, err)
	}
	if err := os.MkdirAll(env.ConfigDir(), 0700); err != nil {
		t.Fatal(err)
	}
	doc.Body = []byte("ssh: {known_hosts: .}")
	if err := ValidateDocument(env, doc); !errors.Is(err, nboot.ErrConfig) {
		t.Fatalf("directory accepted as trust file: %v", err)
	}
	doc.Body = []byte("ssh: {host_key_policy: replace}")
	if _, _, err := resolveSettings(t.Context(), env, Settings{}, doc); err == nil {
		t.Fatal("replace accepted without an explicit trust file")
	}
}
