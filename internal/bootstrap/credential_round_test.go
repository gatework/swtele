package bootstrap

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
)

func TestWatchReopensCredentialsPerRound(t *testing.T) {
	t.Parallel()
	ctx, home := t.Context(), t.TempDir()
	path := filepath.Join(home, "rotation.env")
	write := func(value string) {
		t.Helper()
		if err := os.WriteFile(path, []byte("ROTATION_TEST="+value+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("first")
	r, err := LoadSettings(ctx, nboot.Env{Home: home}, Settings{EnvFile: path, Disabled: true, Query: true})
	if err != nil {
		t.Fatal(err)
	}
	check := func(want string) {
		t.Helper()
		got, err := r.credentials()
		if err != nil || got["ROTATION_TEST"] != want {
			t.Fatalf("wrong credential generation: %v", err)
		}
	}
	check("first")
	write("second")
	check("first")
	if warning, err := r.PrepareWatch(ctx, time.Now()); warning != nil || err != nil {
		t.Fatal(warning, err)
	}
	check("second")
}
