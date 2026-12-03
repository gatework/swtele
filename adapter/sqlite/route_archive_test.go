package sqlite_test

import (
	"database/sql"
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/sqlite"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
)

func TestRouteIndexReusesEntriesAcrossSamplesAndMigrates(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db, err := sqlite.OpenWriter(ctx, t.TempDir())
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
		v := &workflow.View{Ledger: ledger.New(batch, d.Observed, devs), Manifest: m}
		if err := h.Put(ctx, workflow.ArchiveBatch{View: v}); err != nil {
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
		if err != nil || models != 3 || tables != 4 || sets != 2 || entries != 2 || target != 1 || wrong != 0 || ipv6 != 1 {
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
	if _, err := db.ExecContext(ctx, `DROP TABLE hist_route_entry; DROP TABLE hist_route_table;
		DROP TABLE hist_route_set; DROP TABLE hist_route_model; UPDATE history_schema SET version=4`); err != nil {
		t.Fatal(err)
	}
	if _, err := sqlite.NewHistory(ctx, db); err != nil {
		t.Fatal(err)
	}
	verify()
	// Expiring one observation must leave the shared prefix set queryable.
	policy := workflow.DefaultRetention()
	policy.DetailDays = 1
	if _, err := h.Prune(ctx, at.Add(24*time.Hour+time.Minute), policy, false); err != nil {
		t.Fatal(err)
	}
	var models, sets int
	if err := db.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM hist_route_model),(SELECT count(*) FROM hist_route_set)").Scan(&models, &sets); err != nil || models != 2 || sets != 2 {
		t.Fatalf("retained models=%d sets=%d: %v", models, sets, err)
	}
	if _, err := h.Prune(ctx, at.Add(26*time.Hour), policy, false); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM hist_route_model),(SELECT count(*) FROM hist_route_entry)").Scan(&models, &sets); err != nil || models != 0 || sets != 0 {
		t.Fatalf("expired models=%d indexed entries=%d: %v", models, sets, err)
	}
}

func TestRouteIndexMigrationRollsBackUnverifiedModel(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db, err := sqlite.OpenWriter(ctx, t.TempDir())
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
	if _, err := sqlite.NewHistory(ctx, db); err == nil {
		t.Fatal("migration accepted an unverified archived model")
	}
	var version, tables int
	if err := db.QueryRowContext(ctx, "SELECT version,(SELECT count(*) FROM sqlite_schema WHERE name='hist_route_model') FROM history_schema").Scan(&version, &tables); err != nil || version != 4 || tables != 0 {
		t.Fatalf("partial migration: version=%d tables=%d: %v", version, tables, err)
	}
}
