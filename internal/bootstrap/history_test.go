package bootstrap

import (
	"database/sql"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"testing"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/store"
	"github.com/gatework/swtele/ledger"

	"github.com/gatework/swtele/adapter/sqlite"
)

func TestOptionalTablesDisappearingDuringRead(t *testing.T) {
	t.Parallel()
	ctx, root := t.Context(), t.TempDir()
	writer, err := sqlite.OpenWriter(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if _, err = writer.ExecContext(ctx, "CREATE TABLE observation_publications(v); INSERT INTO observation_publications VALUES(1)"); err != nil {
		t.Fatal(err)
	}
	var calls, n int
	err = sqlite.Read(ctx, root, func(db *sql.DB) error {
		calls++
		return withPublications(ctx, db, &n, func() error {
			if err := db.QueryRowContext(ctx, "SELECT count(*) FROM observation_publications").Scan(&n); err != nil {
				return err
			}
			if n != 1 {
				t.Fatalf("wrong initial count %d", n)
			}
			_, err := writer.ExecContext(ctx, "DROP TABLE observation_publications")
			return err
		})
	})
	if err != nil || calls != 2 || n != 0 {
		t.Fatalf("retry reused old count: %d reads, %d rows: %v", calls, n, err)
	}
	if _, err := sqlite.NewHistory(ctx, writer); err != nil {
		t.Fatal(err)
	}
	err = sqlite.ReadHistory(ctx, root, func(*sqlite.History) error {
		_, err := writer.ExecContext(ctx, "DROP TABLE history_schema")
		return err
	})
	if !errors.Is(err, sqlite.ErrGenerationChanged) {
		t.Fatalf("lost history schema: %v", err)
	}
}

func TestFileRotationPreservesDetailedReplayAndAssetObservations(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	r, err := LoadSettings(ctx, nboot.Env{Home: t.TempDir()}, Settings{Disabled: true, Query: true, Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	st := r.App.Ledgers.(*store.Store)
	at := time.Date(2025, 1, 2, 0, 0, 0, 0, time.UTC)
	host := netip.MustParseAddr("192.0.2.1")
	ip := netip.MustParseAddr("198.51.100.2")
	hw := swtele.MAC{2, 0, 0, 0, 0, 2}
	rare := swtele.MAC{2, 0, 0, 0, 0, 7}
	previous := ""
	var first ledger.Manifest
	for i, version := range []string{"old", "new"} {
		instant := at.Add(time.Duration(i) * time.Hour)
		d := swtele.New(device.Device{ID: "edge", Mgmt: host}, instant)
		d.System.Version = version
		d.L3.ARP = []swtele.ARPEntry{{IP: ip, MAC: hw, VLAN: 11, VRF: "blue"}}
		d.L2.MACs = []swtele.MACEntry{{MAC: hw, VLAN: 11, Port: "Gi1", Kind: swtele.MACDynamic}}
		if i == 0 {
			d.L2.MACs = append(d.L2.MACs, swtele.MACEntry{MAC: rare, VLAN: 11, Port: "Gi1", Kind: swtele.MACDynamic})
		}
		rc := cache.Receipt{Device: d.Identity, Stored: true, Source: cache.SourceCollected}
		for _, dim := range []evidence.Dimension{swtele.DimSystem, swtele.DimVersion, swtele.DimARP, swtele.DimMAC} {
			d.Collect(dim, instant)
			d.Observe(dim, evidence.StatusComplete)
			rc.Dimensions = append(rc.Dimensions, cache.DimensionReceipt{Dimension: dim, Status: evidence.StatusComplete, ObservedAt: instant, Source: cache.SourceCollected})
		}
		m, err := st.Publish(ctx, previous, ledger.Manifest{At: instant, Source: "test", Receipts: []cache.Receipt{rc}}, []*swtele.Device{d}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = m
		}
		previous = m.Batch
	}
	// Simulate existing file-only publications (or a writer interrupted before its archive commit).
	if _, err := os.Stat(filepath.Join(r.Data, "swtele.db")); !os.IsNotExist(err) {
		t.Fatalf("fixture already archived: %v", err)
	}
	if n, err := r.App.PruneFiles(ctx, 1); err != nil || n != 1 {
		t.Fatalf("automatic rotation %d: %v", n, err)
	}
	if _, err := st.Manifest(ctx, first.Batch); !errors.Is(err, ledger.ErrNoBatch) {
		t.Fatalf("old file still present: %v", err)
	}
	v, err := r.HistoricalBatch(ctx, at)
	if err != nil {
		t.Fatal(err)
	}
	d := v.Ledger.ByMgmt(host)
	if v.Manifest.Batch != first.Batch || d == nil || d.System.Version != "old" || len(d.L3.ARP) != 1 || d.L3.ARP[0].VRF != "blue" || len(d.L2.MACs) != 2 || d.L2.MACs[0].MAC != hw || len(v.Manifest.Receipts) != 1 || len(v.Manifest.Receipts[0].Dimensions) != 4 {
		t.Fatal("lost historical device, receipts or forwarding tables")
	}
	mixed, _, err := sqlite.LoadAddressBatch(ctx, r.database(), first.Batch, at, []string{rare.String(), ip.String(), hw.String()})
	if err != nil {
		t.Fatal(err)
	}
	reporter := mixed.ByMgmt(host)
	if reporter == nil || len(reporter.L2.MACs) != 2 || reporter.L2.MACs[0].MAC != hw || reporter.L2.MACs[1].MAC != rare ||
		len(mixed.ARP(ip)) != 1 || mixed.PortMACs(reporter, "Gi1") != 2 {
		t.Fatal("mixed address query failed to preserve scoped rows and full port cardinality")
	}
	rows, err := r.Assets(ctx, first.Batch, at.Add(time.Hour), time.Time{}, device.Selector{})
	if err != nil || len(rows) != 0 {
		t.Fatalf("pinned outside time window: %+v %v", rows, err)
	}
	// An older detailed SQLite generation has no compact asset projection.
	db, err := sqlite.OpenWriter(ctx, r.database())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, "DROP TABLE asset_observation; DROP TABLE asset_batch"); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	pr, err := r.PruneHistory(ctx, at.AddDate(1, 0, 0), false)
	if err != nil || pr.Details != 2 {
		t.Fatalf("detail expiry: %+v %v", pr, err)
	}
	if _, err = r.HistoricalBatch(ctx, at); !errors.Is(err, ledger.ErrNoBatch) {
		t.Fatalf("expired cutoff: %v", err)
	}
	rows, err = r.Assets(ctx, first.Batch, time.Time{}, time.Time{}, device.Selector{})
	if err != nil || len(rows) != 1 || rows[0].Version != "old" || rows[0].Device.ID != "edge" || !rows[0].SystemAt.Equal(at) {
		t.Fatalf("asset observation after detail expiry: %+v %v", rows, err)
	}
}

func TestIsolateOldArchive(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	env := nboot.Env{App: App, Home: home}
	data := env.ToolDir("")
	if err := os.MkdirAll(data, 0700); err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(data, "swtele.db")
	if err := os.WriteFile(old, []byte("untouched"), 0400); err != nil {
		t.Fatal(err)
	}
	r, err := LoadSettings(t.Context(), env, Settings{Disabled: true, Pinned: true})
	if err != nil {
		t.Fatal(err)
	}
	if r.database() == data || filepath.Ext(r.database()) != ".sqlite" {
		t.Fatalf("database %q", r.database())
	}
	if got, err := os.ReadFile(old); err != nil || string(got) != "untouched" {
		t.Fatal("modified old database", err)
	}
}
