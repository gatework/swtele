package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"net/netip"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/sightings"
	"github.com/gatework/swtele/adapter/sqlite"
	"github.com/gatework/swtele/history"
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
	l.run(t, 0, &history.BackfillResult{}, "ledger", "backfill")
	database := l.database()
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
	if len(currentTrend) != 1 || len(currentTrend[0].Points) != 1 || currentTrend[0].Points[0].Batch != batches[4] || currentTrend[0].DeviceID != "replacement" || currentTrend[0].DeviceKey == "" {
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
	var stdout, stderr bytes.Buffer
	var doc struct {
		Evidence struct {
			Comparison string `json:"comparison_status"`
		}
	}
	code := Run(t.Context(), []string{"trend", "former", "--select", "site=west", "--metric", "crc", "--port", port, "--from", at, "--to", to, "--offline", "--json"}, Env{Home: l.home, Stdout: &stdout, Stderr: &stderr})
	if code != 0 || json.Unmarshal(stdout.Bytes(), &doc) != nil || doc.Evidence.Comparison != "previous_sample_required" {
		t.Fatalf("split samples require a new baseline: %d %s %s", code, &stdout, &stderr)
	}
	var daily []history.DailyMetric
	l.run(t, 0, &daily, "trend", "--metric", "crc", "--resolution", "day", "--from", day.Format(time.DateOnly), "--to", day.AddDate(0, 0, 1).Format(time.DateOnly), "--select", "id=first", "--port", port)
	if len(daily) != 1 || !daily[0].Day.Equal(day) || daily[0].Count != 3 || daily[0].Growth != "5" || daily[0].Resets != 1 || daily[0].PerHour == nil || *daily[0].PerHour != 2.5 {
		t.Fatal(daily)
	}
	for _, tc := range []struct {
		site   string
		n      int
		growth string
	}{{"west", 2, "3"}, {"east", 1, ""}} {
		daily = nil
		l.run(t, 0, &daily, "trend", "former", "--metric", "crc", "--resolution", "day", "--from", day.Format(time.DateOnly), "--to", day.AddDate(0, 0, 1).Format(time.DateOnly), "--select", "site="+tc.site, "--port", port)
		if len(daily) != 1 || daily[0].Count != tc.n || daily[0].Growth != tc.growth || daily[0].Resets != 0 {
			t.Fatalf("site %s: %+v", tc.site, daily)
		}
	}
	var listed []history.Batch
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

// Legacy projections cannot establish a device generation. Refuse read-only queries without mutating the archive.
func TestLegacyWindowRequiresRebuild(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	at := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	l.save(t, counterSwitch(at, 17))
	l.run(t, 0, &history.BackfillResult{}, "ledger", "backfill")
	db, err := sqlite.OpenWriter(t.Context(), l.database())
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.ExecContext(t.Context(), "UPDATE history_schema SET version=1")
	if closeErr := db.Close(); err != nil || closeErr != nil {
		t.Fatal(err, closeErr)
	}
	file := l.database()
	before, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := Run(t.Context(), []string{"history", "198.51.100.17", "--offline", "--from", at.Format(time.RFC3339)}, Env{Home: l.home, Stdout: &stdout, Stderr: &stderr}); code == 0 {
		t.Fatalf("accepted legacy history: %s", stdout.String())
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

func TestPendingMetricWindowMatchesBackfill(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1)
	publish := func(hour int, value uint64, view string) {
		d := counterSwitch(day.Add(time.Duration(hour)*time.Hour), value)
		d.Identity.Labels = map[string]string{"view": view}
		l.save(t, d)
	}
	read := func() ([]metrics.Series, []history.DailyMetric) {
		t.Helper()
		var raw []metrics.Series
		var daily []history.DailyMetric
		args := []string{"trend", "--metric", "crc", "--port", "GE1/0/1", "--from", day.Format(time.DateOnly), "--to", day.Add(24 * time.Hour).Format(time.DateOnly), "--offline"}
		l.run(t, 0, &raw, append(args, "--resolution", "raw")...)
		l.run(t, 0, &daily, append(args, "--resolution", "day")...)
		return raw, daily
	}
	publish(0, 5, "red")
	if raw, day := read(); len(raw) != 1 || len(day) != 1 {
		t.Fatal(raw, day)
	}
	l.run(t, 0, &history.BackfillResult{}, "ledger", "backfill")
	before, err := os.ReadFile(l.database())
	if err != nil {
		t.Fatal(err)
	}
	publish(2, 10, "red")
	publish(1, 7, "red")
	publish(3, 1, "blue")
	raw, want := read()
	if len(raw) != 2 || len(want) != 2 || want[0].Growth != "5" && want[1].Growth != "5" {
		t.Fatal(raw, want)
	}
	if after, err := os.ReadFile(l.database()); err != nil || !bytes.Equal(before, after) {
		t.Fatal("read changed history", err)
	}
	l.run(t, 0, &history.BackfillResult{}, "ledger", "backfill")
	got, days := read()
	if !reflect.DeepEqual(got, raw) || !reflect.DeepEqual(days, want) {
		t.Fatal(got, days, raw, want)
	}
}

func TestJournalMissReplaysUntilBackfill(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	ctx := t.Context()
	journal, err := sightings.Open(l.store.Root())
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Truncate(time.Second).Add(-2 * time.Hour)
	ip := netip.MustParseAddr("198.51.100.41")
	hw := swtele.MAC{2, 0, 0, 0, 0, 41}
	save := func(at time.Time, port string) string {
		d := counterSwitch(at, 0)
		for _, dim := range []evidence.Dimension{swtele.DimARP, swtele.DimMAC, swtele.DimNeighbors} {
			d.Observe(dim, evidence.StatusComplete)
			d.Collect(dim, at)
		}
		d.Interfaces.Ensure(port).Switching = &swtele.Switchport{Mode: swtele.ModeAccess}
		d.L3.ARP = []swtele.ARPEntry{{IP: ip, MAC: hw, VLAN: 10}}
		d.L2.MACs = []swtele.MACEntry{{MAC: hw, Port: port, Kind: swtele.MACDynamic, VLAN: 10}}
		return l.save(t, d)
	}
	first := save(at, "GE1/0/1")
	if _, err := journal.Record(ctx, ledger.Manifest{Batch: first, At: at}, nil, 0); err != nil {
		t.Fatal(err)
	}
	last := save(at.Add(time.Hour), "GE1/0/2")
	var rows []locate.Record
	l.run(t, 0, &rows, "history", ip.String(), "--offline")
	if len(rows) != 1 || rows[0].Batch != last || len(rows[0].Moves) != 1 {
		t.Fatal(rows)
	}
	if got, err := journal.Records(ctx, last, "", ""); err != nil || got != nil {
		t.Fatal("read wrote journal", got, err)
	}
	l.run(t, 0, &history.BackfillResult{}, "ledger", "backfill")
	got, err := journal.Records(ctx, last, ip.String(), "")
	if err != nil || !reflect.DeepEqual(rows, got) {
		t.Fatal(got, err)
	}
}
