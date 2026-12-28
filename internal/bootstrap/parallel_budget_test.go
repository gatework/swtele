package bootstrap

import (
	"testing"

	"github.com/gatework/netops/v2/batch"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/operator"
)

func TestLinkedCollectionParallelBudget(t *testing.T) {
	t.Parallel()
	env := nboot.Env{Home: t.TempDir(), App: App}
	ctx := operator.WithParallelLimit(t.Context(), 2)
	if _, _, err := resolveSettings(ctx, env, Settings{BoundEnvironment: true, Parallel: batch.MaxWorkers + 1}, nboot.SettingsFile{}); err == nil {
		t.Fatal("host limit masked invalid parallelism")
	}
	for _, tc := range []struct {
		config            string
		flag, limit, want int
	}{
		{"parallel: 3", 0, 2, 2},
		{"parallel: 3", 8, 4, 3},
		{"parallel: 3", 1, 2, 1},
		{"parallel: 3", 8, 0, 8},
		{"", 0, 2, 2},
	} {
		doc := nboot.SettingsFile{Path: "settings.yml", Body: []byte(tc.config)}
		if tc.config == "" {
			doc = nboot.SettingsFile{}
		}
		ctx := operator.WithParallelLimit(t.Context(), tc.limit)
		cfg, _, err := resolveSettings(ctx, env, Settings{BoundEnvironment: true, Parallel: tc.flag}, doc)
		if err != nil || cfg.Parallel != tc.want {
			t.Errorf("%+v: got %d (%v)", tc, cfg.Parallel, err)
		}
	}
}
