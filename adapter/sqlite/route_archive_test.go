package sqlite_test

import (
	"database/sql"
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/sqlite"
	"github.com/gatework/swtele/history"
	"github.com/gatework/swtele/ledger"
)

func TestRouteIndexReusesEntriesAcrossSamples(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	root := t.TempDir()
	db, err := sqlite.OpenWriter(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	h, err := sqlite.NewHistory(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Unix(1700000000, 0).UTC()
	d := swtele.New(device.Device{Mgmt: netip.MustParseAddr("192.0.2.1")}, at)
	d.L3.Forwarding = []swtele.ForwardingTable{
		{Family: "ipv4", ObservedAt: at, Coverage: evidence.StatusComplete, Entries: []swtele.ForwardingEntry{
			{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Selected: swtele.Some(true)},
			{Prefix: netip.MustParsePrefix("198.51.100.0/24"), Installed: swtele.Some(true)},
		}},
		{Family: "ipv6", VRF: "blue", Coverage: evidence.StatusPartial, Entries: []swtele.ForwardingEntry{
			{Prefix: netip.MustParsePrefix("2001:db8::/32"), Selected: swtele.Some(true)},
		}},
	}
	empty := swtele.New(device.Device{Mgmt: netip.MustParseAddr("192.0.2.2")}, at)
	publish := func(batch string) {
		m := ledger.Manifest{Schema: swtele.Schema, Batch: batch, At: d.Observed}
		devs := []*swtele.Device{d, empty}
		v := history.Projection{Ledger: ledger.New(batch, d.Observed, devs), Manifest: m}
		if err := h.Put(ctx, v); err != nil {
			t.Fatal(err)
		}
	}
	publish("first")
	d.Observed = at.Add(time.Hour)
	d.L3.Forwarding[0].ObservedAt = d.Observed
	publish("next")
	verify := func() {
		t.Helper()
		var models, tables, sets, entries, target, wrong, ipv6 int
		err := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM hist_route_model),
			(SELECT count(*) FROM hist_route_table), (SELECT count(*) FROM hist_route_set),
			(SELECT count(*) FROM hist_route_entry),
			(SELECT count(*) FROM hist_route_entry WHERE network='c6336400' AND bits=24 AND ordinal=1),
			(SELECT count(*) FROM hist_route_entry WHERE network='c0000200'),
			(SELECT count(*) FROM hist_route_entry WHERE network='20010db8000000000000000000000000' AND bits=32)`).Scan(&models, &tables, &sets, &entries, &target, &wrong, &ipv6)
		if err != nil || models != 2 || tables != 4 || sets != 2 || entries != 2 || target != 1 || wrong != 0 || ipv6 != 1 {
			t.Fatalf("models=%d tables=%d sets=%d entries=%d target=%d wrong=%d ipv6=%d: %v", models, tables, sets, entries, target, wrong, ipv6, err)
		}
		var payload []byte
		var digest evidence.Digest
		if err := db.QueryRowContext(ctx, "SELECT payload,digest FROM hist_route_entry WHERE network='c6336400'").Scan(&payload, &digest); err != nil || evidence.DigestOf(payload) != digest {
			t.Fatalf("indexed entry digest mismatch: %v", err)
		}
		var sampled sql.NullInt64
		var source, coverage string
		if err := db.QueryRowContext(ctx, "SELECT sampled,source,coverage FROM hist_route_table WHERE vrf='blue' LIMIT 1").Scan(&sampled, &source, &coverage); err != nil || sampled.Valid || source != "rib" || coverage != string(evidence.StatusPartial) {
			t.Fatalf("missing sample time or scope changed: %v, %s, %s, %v", sampled, source, coverage, err)
		}
	}
	verify()
	// Expiring one observation must leave the shared prefix set queryable.
	policy := history.DefaultRetention()
	policy.DetailDays = 1
	if _, err := h.Prune(ctx, at.Add(24*time.Hour+time.Minute), policy, false); err != nil {
		t.Fatal(err)
	}
	var models, sets int
	if err := db.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM hist_route_model),(SELECT count(*) FROM hist_route_set)").Scan(&models, &sets); err != nil || models != 1 || sets != 2 {
		t.Fatalf("retained models=%d sets=%d: %v", models, sets, err)
	}
	if _, err := h.Prune(ctx, at.Add(26*time.Hour), policy, false); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM hist_route_model),(SELECT count(*) FROM hist_route_entry)").Scan(&models, &sets); err != nil || models != 0 || sets != 0 {
		t.Fatalf("expired models=%d indexed entries=%d: %v", models, sets, err)
	}
}

func TestHistoryRejectsOlderSchemaWithoutMutation(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	root := t.TempDir()
	db, err := sqlite.OpenWriter(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := sqlite.NewHistory(ctx, db); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `DROP TABLE hist_route_entry; DROP TABLE hist_route_table;
		DROP TABLE hist_route_set; DROP TABLE hist_route_model; UPDATE history_schema SET version=4;
		INSERT INTO hist_device(id,model) VALUES('invalid',x'7B7D')`); err != nil {
		t.Fatal(err)
	}
	if _, err := sqlite.NewHistory(ctx, db); !errors.Is(err, ledger.ErrRebuildRequired) {
		t.Fatalf("writer accepted older history: %v", err)
	}
	if _, err := sqlite.BatchPoints(ctx, root); !errors.Is(err, ledger.ErrRebuildRequired) {
		t.Fatalf("reader accepted older history: %v", err)
	}
	var version, tables int
	if err := db.QueryRowContext(ctx, "SELECT version,(SELECT count(*) FROM sqlite_schema WHERE name='hist_route_model') FROM history_schema").Scan(&version, &tables); err != nil || version != 4 || tables != 0 {
		t.Fatalf("partial migration: version=%d tables=%d: %v", version, tables, err)
	}
}

func TestUnrequestedTablesRemainAbsent(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	at := time.Unix(1700000000, 0).UTC()
	d := swtele.New(device.Device{ID: "sw", Mgmt: netip.MustParseAddr("192.0.2.2")}, at)
	d.Observe(swtele.DimCPU, evidence.StatusComplete)
	d.Collect(swtele.DimCPU, at)
	r := publishRoutes(t, d)
	var versions, routes int
	if err := r.db.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM hist_table),(SELECT count(*) FROM hist_route_model)").Scan(&versions, &routes); err != nil || versions != 0 || routes != 0 {
		t.Fatalf("unrequested projections: %d %d %v", versions, routes, err)
	}
	h, err := sqlite.NewHistory(ctx, r.db)
	if err != nil {
		t.Fatal(err)
	}
	var assets int
	if err := r.db.QueryRowContext(ctx, "SELECT count(*) FROM asset_observation").Scan(&assets); err != nil || assets != 0 {
		t.Fatalf("unrequested asset rows: %d %v", assets, err)
	}
	meta, rows, err := h.DeviceTable(ctx, r.point.ID, "sw", swtele.DimARP, netip.Addr{}, swtele.MAC{})
	if err != nil || meta.Coverage != evidence.StatusNotRequested || len(rows) != 0 {
		t.Fatalf("omitted: %+v %v", meta, err)
	}
	if err := h.VerifyDetail(ctx, r.point); err != nil {
		t.Fatal(err)
	}
	d.Observe(swtele.DimARP, evidence.StatusComplete)
	d.Collect(swtele.DimARP, at)
	if err := h.Put(ctx, replayProjection("new", at.Add(time.Minute), d)); err != nil {
		t.Fatal(err)
	}
	meta, rows, err = h.DeviceTable(ctx, "new", "sw", swtele.DimARP, netip.Addr{}, swtele.MAC{})
	if err != nil || meta.Coverage != evidence.StatusComplete || len(rows) != 0 || !meta.ObservedAt.Equal(at) {
		t.Fatalf("empty: %+v %v", meta, err)
	}
}

// Build an actual strict-key schema to catch inserts which only work on v8.
func TestUnrequestedTablesLegacyV7(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db, err := sqlite.OpenWriter(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	schema, err := os.ReadFile("history_archive.sql")
	if err != nil {
		t.Fatal(err)
	}
	legacy := strings.NewReplacer("VALUES (8)", "VALUES (7)", "arp TEXT REFERENCES", "arp TEXT NOT NULL REFERENCES", "fdb TEXT REFERENCES", "fdb TEXT NOT NULL REFERENCES").Replace(string(schema))
	if _, err := db.ExecContext(ctx, legacy); err != nil {
		t.Fatal(err)
	}
	h, err := sqlite.NewHistory(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Unix(1700000000, 0).UTC()
	d := swtele.New(device.Device{ID: "sw", Mgmt: netip.MustParseAddr("192.0.2.2")}, at)
	d.Observe(swtele.DimCPU, evidence.StatusComplete)
	d.Collect(swtele.DimCPU, at)
	if err := h.Put(ctx, replayProjection("legacy", at, d)); err != nil {
		t.Fatal(err)
	}
	var version, refs int
	if err := db.QueryRowContext(ctx, "SELECT version, (SELECT count(*) FROM hist_member WHERE arp IS NOT NULL AND fdb IS NOT NULL) FROM history_schema").Scan(&version, &refs); err != nil || version != 7 || refs != 1 {
		t.Fatalf("legacy writer changed schema or omitted mandatory references: %d %d %v", version, refs, err)
	}
}
