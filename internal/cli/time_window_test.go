package cli

import (
	"crypto/sha256"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/netops/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/sqlite"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/metrics"
)

// Query archived identities after a rename and keep the newest batch outside
// the window. Neither the current name nor an excluded sample can bridge a gap.
func TestArchiveTimeWindows(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1)
	const large = uint64(1 << 54)
	const port = "GE1/0/1"
	ip := netip.MustParseAddr("198.51.100.35")
	mac := swtele.MAC{2, 0, 0, 0, 0, 35}
	var batches []string
	for i, n := range []uint64{large, large + 3, large + 5, 2, 9} {
		at := day.Add(time.Duration(i-1) * time.Hour)
		d := counterSwitch(at, n)
		d.Identity.ID = "first"
		d.Identity.Name = "former"
		d.Identity.Site = "west"
		if i == 2 {
			d.Identity.Site = "east"
		}
		if i == 4 {
			d.Identity.ID = "replacement"
			d.Identity.Name = "current"
		}
		for _, dim := range []evidence.Dimension{swtele.DimARP, swtele.DimMAC, swtele.DimNeighbors} {
			d.Collect(dim, at)
			d.Observe(dim, evidence.StatusComplete)
		}
		d.Interfaces.Ensure(port).Switching = &swtele.Switchport{Mode: swtele.ModeAccess}
		d.L3.ARP = []swtele.ARPEntry{{IP: ip, MAC: mac, VLAN: 27}}
		d.L2.MACs = []swtele.MACEntry{{MAC: mac, Kind: swtele.MACDynamic, VLAN: 27, Port: port}}
		batches = append(batches, l.save(t, d))
	}
	l.run(t, 0, &workflow.BackfillResult{}, "ledger", "backfill")
	database := filepath.Join(l.store.Root(), "swtele.db")
	fingerprint := func() [32]byte {
		t.Helper()
		b, err := os.ReadFile(database)
		if err != nil {
			t.Fatal(err)
		}
		return sha256.Sum256(b)
	}
	before := fingerprint()
	at := day.Format(time.RFC3339)
	to := day.Add(3 * time.Hour).Format(time.RFC3339)
	var current []ledger.Summary
	l.run(t, 0, &current, "ledger", "list")
	if len(current) != len(batches) || current[0].Batch != batches[4] || !current[0].Latest {
		t.Fatal(current)
	}
	var currentTrend []metrics.Series
	l.run(t, 0, &currentTrend, "trend", "current", "--select", "site=west", "--batch", batches[4], "--batches", "1", "--port", port)
	if len(currentTrend) != 1 || len(currentTrend[0].Points) != 1 || currentTrend[0].Points[0].Batch != batches[4] || currentTrend[0].DeviceID != "" {
		t.Fatal(currentTrend)
	}
	l.run(t, 0, &currentTrend, "trend", "current", "--batch", batches[4], "--batches", "5", "--port", port)
	if len(currentTrend) != 1 || len(currentTrend[0].Points) != 1 || currentTrend[0].Points[0].Batch != batches[4] || currentTrend[0].Points[0].Delta.OK {
		t.Fatalf("replacement inherited retired counter history: %+v", currentTrend)
	}
	var series []metrics.Series
	l.run(t, 0, &series, "trend", "former", "--select", "site=west", "--metric", "crc", "--port", port, "--from", at, "--to", to, "--offline")
	if len(series) != 2 {
		t.Fatalf("filtered series: %+v", series)
	}
	for i, s := range series {
		if s.DeviceID != "first" || len(s.Points) != 1 || s.Points[0].Delta.OK || s.Points[0].Batch != batches[1+2*i] {
			t.Fatalf("interrupted identity: %+v", s)
		}
	}
	l.run(t, 0, &series, "trend", "--resolution", "raw", "--select", "id=first", "--port", port, "--from", at, "--to", to)
	if len(series) != 1 || len(series[0].Points) != 3 || series[0].Points[0].Value.String() != "18014398509481987" || series[0].Points[1].Delta.V != 2 || !series[0].Points[2].Reset {
		t.Fatal(series)
	}
	var daily []workflow.DailyMetric
	l.run(t, 0, &daily, "trend", "--metric", "crc", "--resolution", "day", "--from", day.Format(time.DateOnly), "--to", day.AddDate(0, 0, 1).Format(time.DateOnly), "--select", "id=first", "--port", port)
	if len(daily) != 1 || !daily[0].Day.Equal(day) || daily[0].Count != 3 || daily[0].Growth != "5" || daily[0].Resets != 1 || daily[0].PerHour == nil || *daily[0].PerHour != 2.5 {
		t.Fatal(daily)
	}
	var listed []workflow.HistoricalBatch
	l.run(t, 0, &listed, "ledger", "list", "--from", at, "--to", to)
	if len(listed) != 3 || listed[0].Batch != batches[3] || listed[2].Batch != batches[1] || !listed[0].Detail {
		t.Fatal(listed)
	}
	l.run(t, 0, &listed, "ledger", "list", "--archive", "--batch", batches[2])
	if len(listed) != 1 || listed[0].Batch != batches[2] {
		t.Fatal(listed)
	}
	var seen []locate.Sighting
	for _, target := range []string{ip.String(), mac.String()} {
		l.run(t, 0, &seen, "history", target, "--from", at, "--to", day.Add(time.Nanosecond).Format(time.RFC3339Nano))
		if len(seen) != 1 || seen[0].IP != ip || seen[0].MAC != mac || !seen[0].ObservedAt.Equal(day) {
			t.Fatal(seen)
		}
	}
	if got := fingerprint(); got != before {
		t.Fatal("archive query changed SQLite bytes")
	}
}

// Schema 1 kept table clocks outside the device model. Reading its history
// must recover the recorded attachment without adding a projection or upgrading.
func TestLegacyWindowUsesRecordedTableClocks(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	at := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	d := counterSwitch(at, 17)
	ip := netip.MustParseAddr("198.51.100.17")
	mac := swtele.MAC{2, 0, 0, 0, 0, 17}
	d.Collected = nil
	for _, dim := range []evidence.Dimension{swtele.DimNeighbors, swtele.DimARP, swtele.DimMAC} {
		d.Observe(dim, evidence.StatusComplete)
	}
	d.Interfaces.Ensure("GE1/0/1").Switching = &swtele.Switchport{Mode: swtele.ModeAccess}
	d.L3.ARP = []swtele.ARPEntry{{IP: ip, MAC: mac, VLAN: 27}}
	d.L2.MACs = []swtele.MACEntry{{MAC: mac, VLAN: 27, Port: "GE1/0/1", Kind: swtele.MACDynamic}}
	l.save(t, d)
	l.run(t, 0, &workflow.BackfillResult{}, "ledger", "backfill")
	db, err := sqlite.OpenWriter(t.Context(), l.store.Root())
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.ExecContext(t.Context(), "UPDATE hist_table SET sampled=?; DELETE FROM hist_endpoint; DROP TABLE hist_endpoint_revision; UPDATE history_schema SET version=1", at.UnixNano())
	if closeErr := db.Close(); err != nil || closeErr != nil {
		t.Fatal(err, closeErr)
	}
	file := filepath.Join(l.store.Root(), "swtele.db")
	before, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var seen []locate.Sighting
	l.run(t, 0, &seen, "history", ip.String(), "--offline", "--from", at.Format(time.RFC3339), "--to", at.Add(time.Nanosecond).Format(time.RFC3339Nano))
	if len(seen) != 1 || seen[0].IP != ip || seen[0].MAC != mac || !seen[0].ObservedAt.Equal(at) {
		t.Fatalf("unindexed legacy attachment: %+v", seen)
	}
	after, err := os.ReadFile(file)
	if err != nil || sha256.Sum256(before) != sha256.Sum256(after) {
		t.Fatal("legacy database changed", err)
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, err := os.Stat(file + suffix); !os.IsNotExist(err) {
			t.Fatal("unexpected SQLite sidecar", suffix, err)
		}
	}
}
