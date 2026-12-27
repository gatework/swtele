package bootstrap

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/observations"
	"github.com/gatework/swtele/adapter/sqlite"
	"github.com/gatework/swtele/adapter/store"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/overlay"
)

func TestObservationSettings(t *testing.T) {
	t.Parallel()
	for _, body := range []string{
		"observation_skew: -1m",
		"observation_sources: [{name: dc, kind: fabric, path: old, settings: new.yml}]",
		"observation_sources: [{name: dc, kind: fabric, path: '  '}]",
		"observation_sources: [{kind: wireless, path: wlan}]",
		"observation_sources: [{name: a, kind: private-invalid, path: dc}]",
		"observation_sources: [{name: a, kind: fabric, path: dc}, {name: a, kind: wireless, path: wlan}]",
	} {
		doc := nboot.SettingsFile{Path: filepath.Join(t.TempDir(), "settings.yml"), Body: []byte(body)}
		_, _, resolved := resolveSettings(t.Context(), nboot.Env{}, Settings{}, doc)
		for _, err := range []error{ValidateSettings(doc.Body), resolved} {
			if !errors.Is(err, nboot.ErrConfig) || strings.Contains(err.Error(), "private-invalid") {
				t.Fatalf("unsafe or missing source error: %v", err)
			}
		}
	}
}

func observationFixture(t *testing.T) (*Resources, workflow.Source, string) {
	t.Helper()
	root := t.TempDir()
	at := time.Date(2025, 2, 1, 1, 0, 0, 0, time.UTC)
	host := netip.MustParseAddr("192.0.2.1")
	for _, x := range []struct{ dir, command, body string }{
		{"dc", "show nve vni", "Interface VNI Multicast-group State Mode Type [BD/VRF] Flags\nnve1 10100 UnicastBGP Up CP L2 [100] SA\n"},
		{"wlan", "display wlan client verbose", "Total number of clients: 1\n MAC address : 0200-0000-0010\n IPv4 address : 192.0.2.10\n AP name : AP-1\n SSID : staff\n VLAN ID : 20\n"},
	} {
		c := capture.Capture{Host: host, Outputs: []capture.Output{{Command: x.command, Raw: x.body, RecordedAt: at}}}
		if err := snapshot.WriteExport(t.Context(), filepath.Join(root, x.dir, host.String()), "default", device.Device{ID: "sw", Mgmt: host, Platform: "h3c"}, c); err != nil {
			t.Fatal(err)
		}
	}
	latest := filepath.Join(root, "latest")
	if err := os.Symlink("dc", latest); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(root, "swtele.yml")
	body := "observation_skew: 7m\nobservation_sources:\n - {name: wlan, kind: wireless, path: wlan}\n - {name: dc, kind: fabric, path: latest}\n"
	if err := os.WriteFile(cfg, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	env := nboot.Env{Home: root}
	opts := Settings{Path: cfg, Query: true, Offline: true, Pinned: true, ReadOnly: true}
	reader, err := LoadSettings(t.Context(), env, opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(reader.Data); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only load created data: %v", err)
	}
	opts.ReadOnly = false
	r, err := LoadSettings(t.Context(), env, opts)
	if err != nil {
		t.Fatal(err)
	}
	r.App.Inventory = fixtureInventory(t, device.Device{ID: "sw", Mgmt: host, Platform: "h3c"}).Inventory
	src, err := Source(seedDir(t, at, host))
	if err != nil {
		t.Fatal(err)
	}
	return r, src, latest
}

func TestObservationPublicationAndReplay(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	r, src, latest := observationFixture(t)
	archive := r.App.ArchivePublished
	interrupted := errors.New("archive offline")
	r.App.ArchivePublished = func(context.Context, *workflow.View, []locate.Sighting) error { return interrupted }
	out, err := r.App.Build(ctx, src, nil, device.Selector{}, ledger.Manifest{})
	var committed *workflow.BatchCommittedError
	if !errors.As(err, &committed) || !errors.Is(err, interrupted) || committed.Batch != out.Manifest.Batch {
		t.Fatalf("missing recoverable publication: %+v %v", out, err)
	}
	m, err := r.App.Ledgers.Manifest(ctx, out.Manifest.Batch)
	if err != nil || !m.ExternalDigest.Valid() || len(m.ExternalSources) != 2 || m.ObservationSkew != 7*time.Minute {
		t.Fatalf("frozen manifest: %+v %v", m, err)
	}
	body, err := store.ReadExternal(ctx, r.Data, m)
	if err != nil || evidence.DigestOf(body) != m.ExternalDigest || strings.Contains(string(body), "display wlan") {
		t.Fatalf("invalid normalized sidecar: %v", err)
	}
	if err := os.Remove(latest); err != nil {
		t.Fatal(err)
	}
	r.App.ArchivePublished = archive
	r.Config.ObservationSkew = time.Hour
	r.Config.TrunkLimit = 7
	lookupObservation(t, r, m, false)
	if _, err := r.BackfillHistory(ctx); err != nil {
		t.Fatal(err)
	}
	lookupObservation(t, r, m, true)
	legacy := m
	legacy.ExternalSources = nil
	lookupObservation(t, r, legacy, true)
	replay, err := r.App.Build(ctx, src, nil, device.Selector{}, ledger.Manifest{ReplayedFrom: m.Batch})
	if err != nil || replay.Manifest.Batch == m.Batch || replay.Manifest.ExternalDigest != m.ExternalDigest || replay.Manifest.ObservationSkew != m.ObservationSkew || replay.Manifest.TrunkLimit != m.TrunkLimit || m.TrunkLimit != 32 {
		t.Fatalf("replay lost its source batch: %+v %v", replay, err)
	}
	lookupObservation(t, r, replay.Manifest, true)
	checkReplaySourceVersions(t, r, src, m)
	if next, err := r.App.Build(ctx, src, nil, device.Selector{}, ledger.Manifest{}); err == nil || next.Manifest.Batch != "" {
		t.Fatalf("missing source published: %+v %v", next, err)
	}
	if last, err := r.App.Ledgers.Latest(ctx); err != nil || last != replay.Manifest.Batch {
		t.Fatalf("failed collection moved LATEST: %s %v", last, err)
	}
	checkIncompleteProjection(t, r, m, body)
}

func checkReplaySourceVersions(t *testing.T, r *Resources, src workflow.Source, m ledger.Manifest) {
	t.Helper()
	path := filepath.Join(r.Data, "ledger", m.Batch, "manifest.json")
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	bad := bytes.Replace(body, []byte(m.ExternalSources["wlan"]), []byte(m.ExternalSources["dc"]), 1)
	if bytes.Equal(bad, body) {
		t.Fatal("source versions absent from the published manifest")
	}
	if err := os.WriteFile(path, bad, 0600); err != nil {
		t.Fatal(err)
	}
	next, err := r.App.Build(t.Context(), src, nil, device.Selector{}, ledger.Manifest{ReplayedFrom: m.Batch})
	if err == nil || !strings.Contains(err.Error(), "source list mismatch") || next.Manifest.Batch != "" {
		t.Fatalf("replay published conflicting source versions: %+v %v", next, err)
	}
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
	m.ExternalDigest = ""
	if err := r.ReadObservationBatch(t.Context(), m, func(*sql.DB) error { return nil }, func([]overlay.Snapshot) error { return nil }); err == nil {
		t.Fatal("accepted a source list with no aggregate digest")
	}
}

func lookupObservation(t *testing.T, r *Resources, m ledger.Manifest, indexed bool) {
	t.Helper()
	ctx := t.Context()
	var usedIndex bool
	ip := netip.MustParseAddr("192.0.2.10")
	var result overlay.Result
	err := r.ReadObservationBatch(ctx, m, func(db *sql.DB) error {
		usedIndex = true
		var err error
		result, err = observations.FindBatch(ctx, db, m.Batch, ip, overlay.Scope{}, m.ObservationSkew)
		return err
	}, func(snaps []overlay.Snapshot) error {
		usedIndex = false
		if len(snaps) != 2 || snaps[0].Origin != "wlan" || snaps[1].Origin != "dc" || snaps[0].At.Year() != 2025 {
			t.Fatalf("lost frozen source identities or timestamps: %+v", snaps)
		}
		result = overlay.Locate(snaps, ip, overlay.Scope{}, m.ObservationSkew)
		return nil
	})
	if err != nil || usedIndex != indexed || len(result.Matches) != 1 || result.Matches[0].IP != ip {
		t.Fatalf("bound lookup index=%t want %t result=%+v error=%v", usedIndex, indexed, result, err)
	}
	hw := result.Matches[0].MAC
	targets, err := r.TargetObservations(ctx, m, []string{ip.String(), hw})
	if err != nil {
		t.Fatal(err)
	}
	if got := targets.Locate(ip.String(), overlay.Scope{}, m.ObservationSkew); !reflect.DeepEqual(got, result) {
		t.Fatalf("batch lookup lost IP evidence: %+v", got)
	}
	mac, _ := swtele.ParseMAC(hw)
	single, err := r.FindMACObservation(ctx, m, mac, overlay.Scope{}, m.ObservationSkew)
	if got := targets.Locate(hw, overlay.Scope{}, m.ObservationSkew); err != nil || !reflect.DeepEqual(got, single) {
		t.Fatalf("batch lookup lost MAC evidence: %+v %v", got, err)
	}

}

func checkIncompleteProjection(t *testing.T, r *Resources, m ledger.Manifest, body []byte) {
	t.Helper()
	ctx := t.Context()
	db, err := sqlite.OpenWriter(ctx, r.database())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, "DELETE FROM observation_publications WHERE batch=? AND origin='wlan'", m.Batch); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	lookupObservation(t, r, m, false)
	path := filepath.Join(r.Data, "ledger", m.Batch, "external.json")
	ip := netip.MustParseAddr("192.0.2.10")
	mac := swtele.MAC{2, 0, 0, 0, 0, 0x10}
	byIP, err := r.FindObservation(ctx, m, ip, overlay.Scope{}, m.ObservationSkew)
	if err != nil || len(byIP.Matches) != 1 || byIP.Matches[0].AP != "AP-1" {
		t.Fatalf("IP lookup lost the frozen AP: %+v %v", byIP, err)
	}
	byMAC, err := r.FindMACObservation(ctx, m, mac, overlay.Scope{}, m.ObservationSkew)
	if err != nil || len(byMAC.Matches) != 1 || byMAC.Matches[0].AP != "AP-1" {
		t.Fatalf("MAC lookup lost the frozen AP: %+v %v", byMAC, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := r.restoreArchiveSources(ctx, m); err == nil {
		t.Fatal("one indexed source vouched for two sources after sidecar loss")
	}
	if err := os.WriteFile(path, []byte("[]"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := r.ReadObservationBatch(ctx, m, func(*sql.DB) error { return nil }, func([]overlay.Snapshot) error { return nil }); err == nil {
		t.Fatal("incomplete index and corrupt sidecar returned a definitive lookup")
	}
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
	if err := r.restoreArchiveSources(ctx, m); err != nil {
		t.Fatal(err)
	}
	lookupObservation(t, r, m, true)
}

func TestWatchScheduleAndSSHValidation(t *testing.T) {
	t.Parallel()
	east := 8
	cfg := Config{Timezone: &east}
	spec, err := cfg.WatchSchedule("0 8 * * *")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2025, 1, 2, 23, 0, 0, 0, time.UTC)
	if !spec.Next(start).Equal(start.Add(time.Hour)) {
		t.Fatalf("cron ignores configured zone: %v", spec.Next(start))
	}
	for _, body := range []string{"ssh: {connect_retries: 6}", "ssh: {host_key_policy: replace}"} {
		if err := ValidateSettings([]byte(body)); !errors.Is(err, nboot.ErrConfig) {
			t.Fatalf("accepted invalid transport settings: %v", err)
		}
	}
}
