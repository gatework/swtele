package bootstrap

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/credential"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/secret"

	"github.com/gatework/swtele"
)

func TestStandaloneRouteRuntimeColdAndReused(t *testing.T) {
	t.Parallel()
	const command = "display ip routing-table"
	const body = "Destinations : 1 Routes : 1\nDestination/Mask Proto Pre Cost NextHop Interface\n" +
		"203.0.113.0/24 Static 60 0 192.0.2.254 Vlan2\n"
	home := t.TempDir()
	cfg := filepath.Join(home, "swtele.yml")
	inventory := "devices:\n  - {id: leaf, mgmt: 192.0.2.1, platform: h3c}\n" +
		"  - {id: other, mgmt: 192.0.2.2, platform: h3c}\n"
	if err := os.WriteFile(cfg, []byte("data_dir: data\ninventory: devices.yml\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "devices.yml"), []byte(inventory), 0600); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Truncate(time.Second)
	dial := &fakeDialer{own: map[string]string{command: body}, at: at}
	var credentialReads atomic.Int32
	load := func(offline bool) *Resources {
		t.Helper()
		r, err := LoadSettings(t.Context(), nboot.Env{Home: home}, Settings{
			Path: cfg, EnvFile: filepath.Join(home, "missing.env"), Query: true, ReadOnly: true, Offline: offline,
		})
		if err != nil || r.Environment != nil || r.runtime == nil {
			t.Fatalf("standalone runtime unavailable (offline %t): %v", offline, err)
		}
		r.runtime.liveDialer = func() (ops.Dialer, error) { return dial, nil }
		r.runtime.creds = credentialSource(func() (map[string]string, error) {
			credentialReads.Add(1)
			return nil, errors.New("unexpected credential lookup")
		})
		return r
	}
	host := netip.MustParseAddr("192.0.2.1")
	read := func(r *Resources, mode cache.Mode, now time.Time) ([]*swtele.Device, cache.Freshness, error) {
		t.Helper()
		member, ok := r.Inventory.ByAddr(host)
		if !ok || r.Inventory.Len() != 2 {
			t.Fatal("standalone settings did not load the inventory")
		}
		devs, fs, err := r.ReadRuntime(t.Context(), []device.Device{member}, []evidence.Dimension{swtele.DimForwarding},
			mode, func() time.Time { return now }, "ipv4")
		if len(fs) != 1 || fs[0].Receipt == nil || fs[0].Device.Mgmt != host {
			t.Fatalf("selected device receipt: %+v, %v", fs, err)
		}
		return devs, fs[0], err
	}

	r := load(true)
	custom := nboot.Env{Home: home, Environ: map[string]string{"GATEWORK_DATA_HOME": filepath.Join(home, "data")}}
	if want := custom.DataRoot(); r.Data != want {
		t.Fatalf("standalone data root = %q, want %q", r.Data, want)
	}
	devs, f, err := read(r, cache.ModeOffline, at)
	if err == nil || len(devs) != 0 || f.Failure == "" || f.Receipt.Source != cache.SourceUnavailable ||
		len(dial.opened) != 0 || credentialReads.Load() != 0 {
		t.Fatalf("cold offline query: %+v, %v", f, err)
	}
	if _, err := os.Stat(r.Data); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cold offline query created data directory: %v", err)
	}

	for _, want := range []cache.Source{cache.SourceCollected, cache.SourceReused} {
		r = load(false)
		now := at
		if want == cache.SourceCollected {
			r.runtime.creds = credential.Static{Username: "test", Password: secret.New("test")}
		} else {
			now = at.Add(nboot.DefaultRuntimeTTL - time.Minute)
		}
		devs, f, err = read(r, cache.ModeAuto, now)
		if err != nil || len(devs) != 1 || f.Receipt.Source != want || !f.Oldest.Equal(at) ||
			!slices.Equal(dial.opened, []netip.Addr{host}) || !slices.Equal(dial.asked, []string{command}) || credentialReads.Load() != 0 {
			t.Fatalf("want %s: %+v, probes %v, hosts %v, %v", want, f, dial.asked, dial.opened, err)
		}
		table := devs[0].L3.Table("default", "ipv4")
		if table == nil || !table.Coverage.Complete() || len(table.Entries) != 1 || table.Entries[0].Prefix != netip.MustParsePrefix("203.0.113.0/24") {
			t.Fatalf("decoded forwarding table: %+v", table)
		}
	}
}
