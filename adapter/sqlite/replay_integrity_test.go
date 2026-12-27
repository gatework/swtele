package sqlite_test

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/sqlite"
	"github.com/gatework/swtele/history"
	"github.com/gatework/swtele/ledger"
)

func replayDevice() *swtele.Device {
	d := testRouteDevice("192.0.2.1")
	d.Identity.ID = "edge"
	d.System.Version = "one"
	for i := range 2 {
		mac := swtele.MAC{2, 0, 0, 0, 0, byte(i + 1)}
		ip := netip.AddrFrom4([4]byte{192, 0, 2, byte(10 + i)})
		d.L3.ARP = append(d.L3.ARP, swtele.ARPEntry{IP: ip, MAC: mac, Age: swtele.Some(time.Duration(i) * time.Second)})
		d.L2.MACs = append(d.L2.MACs, swtele.MACEntry{MAC: mac, Port: "GE1/0/1", Kind: swtele.MACDynamic})
	}
	return d
}

func replayProjection(batch string, at time.Time, d *swtele.Device) history.Projection {
	return history.Projection{
		Manifest: ledger.Manifest{Batch: batch, At: at, Schema: swtele.Schema, Index: map[string]ledger.DeviceIndex{d.Identity.Mgmt.String(): ledger.IndexDevice(d)}},
		Ledger:   ledger.New(batch, at, []*swtele.Device{d}),
	}
}

func TestBatchReplayRejectsSubstitutionAndDamage(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, damage string
		metadata     bool
	}{
		{"device from same host", "UPDATE hist_member SET device=(SELECT device FROM hist_member WHERE batch='other') WHERE batch='route-a'", false},
		{"arp from same host", "UPDATE hist_member SET arp=(SELECT arp FROM hist_member WHERE batch='other') WHERE batch='route-a'", false},
		{"fdb from same host", "UPDATE hist_member SET fdb=(SELECT fdb FROM hist_member WHERE batch='other') WHERE batch='route-a'", false},
		{"truncated arp", "DELETE FROM hist_address WHERE source=(SELECT arp FROM hist_member WHERE batch='route-a') AND ordinal=1", false},
		{"edited port", "UPDATE hist_address SET port='GE1/0/8' WHERE source=(SELECT fdb FROM hist_member WHERE batch='route-a')", false},
		{"swapped dimensions", "UPDATE hist_member SET arp=fdb,fdb=arp", true},
		{"wrong reporter", "UPDATE hist_table SET host='192.0.2.99'", true},
		{"wrong inventory id", "UPDATE hist_table SET device_id='other'", true},
		{"wrong clock", "UPDATE hist_table SET sampled=NULL", true},
		{"wrong coverage", "UPDATE hist_table SET coverage='partial'", true},
		{"wrong name", "UPDATE hist_member SET name='another'", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			a := publishRoutes(t, replayDevice())
			h, err := sqlite.NewHistory(ctx, a.db)
			if err != nil {
				t.Fatal(err)
			}
			other := replayDevice()
			other.System.Version = "two"
			other.L3.ARP[1].VLAN = 101
			other.L2.MACs[1].VLAN = 101
			if err := h.Put(ctx, replayProjection("other", a.point.At, other)); err != nil {
				t.Fatal(err)
			}
			if _, err := a.db.ExecContext(ctx, tc.damage); err != nil {
				t.Fatal(err)
			}
			if err := h.VerifyDetail(ctx, a.point); !errors.Is(err, sqlite.ErrBatchConflict) {
				t.Errorf("pre-rotation check accepted a damaged publication: %v", err)
			}
			if l, _, err := sqlite.LoadBatch(ctx, a.root, a.point); !errors.Is(err, sqlite.ErrBatchConflict) || l != nil {
				t.Errorf("full replay accepted damaged publication: loaded=%v err=%v", l != nil, err)
			}
			if tc.metadata {
				if l, _, err := sqlite.LoadAddressBatch(ctx, a.root, a.point.ID, a.point.At, []string{"192.0.2.10"}); !errors.Is(err, sqlite.ErrBatchConflict) || l != nil {
					t.Errorf("targeted replay accepted wrong table metadata: loaded=%v err=%v", l != nil, err)
				}
			}
		})
	}
}

func TestBatchReplayPartialAddressesDoNotRequireCompleteDigest(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	a := publishRoutes(t, replayDevice())
	l, _, err := sqlite.LoadAddressBatch(ctx, a.root, a.point.ID, a.point.At, []string{"192.0.2.10"})
	if err != nil {
		t.Fatal(err)
	}
	d := l.Devices()[0]
	if len(d.L3.ARP) != 1 || len(d.L2.MACs) != 1 || l.PortMACs(d, "GE1/0/1") != 2 {
		t.Fatal("targeted replay loaded unrelated rows or lost port cardinality")
	}
	if _, err := a.db.ExecContext(ctx, "DELETE FROM hist_port; DELETE FROM hist_address WHERE ordinal=1"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := sqlite.LoadAddressBatch(ctx, a.root, a.point.ID, a.point.At, []string{"192.0.2.10"}); !errors.Is(err, sqlite.ErrBatchConflict) {
		t.Fatalf("unchecked full-address fallback: %v", err)
	}
}

func TestBatchReplayPreservesMappedAddresses(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	d := replayDevice()
	ip := d.L3.ARP[0].IP
	mapped := netip.AddrFrom16(ip.As16())
	d.L3.ARP[0].IP = mapped
	d.L2.MACs[0].Remote = mapped
	a := publishRoutes(t, d)
	h, err := sqlite.NewHistory(ctx, a.db)
	if err != nil {
		t.Fatal(err)
	}
	l, _, err := sqlite.LoadBatch(ctx, a.root, a.point)
	if err != nil {
		t.Fatal(err)
	}
	got := l.Devices()[0]
	if got.L3.ARP[0].IP != mapped || got.L2.MACs[0].Remote != mapped {
		t.Error("replay changed the stored addresses")
	}
	for _, needle := range []netip.Addr{ip, mapped} {
		rows, err := h.Lookup(ctx, a.point.ID, needle, swtele.MAC{})
		if err != nil || len(rows) != 2 {
			t.Errorf("lookup %s returned %d rows: %v", needle, len(rows), err)
		}
		for _, dim := range []evidence.Dimension{swtele.DimARP, swtele.DimMAC} {
			_, records, err := h.DeviceTable(ctx, a.point.ID, "edge", dim, needle, swtele.MAC{})
			if err != nil || len(records) != 1 {
				t.Errorf("table %s for %s returned %d rows: %v", dim, needle, len(records), err)
			}
		}
	}
}

func TestInheritedMemberMustMatchArchivedParent(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	a := publishRoutes(t, replayDevice())
	h, err := sqlite.NewHistory(ctx, a.db)
	if err != nil {
		t.Fatal(err)
	}
	d := replayDevice()
	d.Identity.Platform = "nxos"
	child := replayProjection("child", a.point.At.Add(time.Hour), d)
	child.Manifest.Parent = a.point.ID
	child.Manifest.Refreshed = &ledger.Refreshed{}
	if err := h.Put(ctx, child); !errors.Is(err, sqlite.ErrBatchConflict) {
		t.Errorf("inherited a different generation: %v", err)
	}
	if found, err := h.Has(ctx, "child"); found || err != nil {
		t.Fatalf("inconsistent child committed: %v %v", found, err)
	}
}

func TestInheritedMemberSurvivesParentExpiry(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	a := publishRoutes(t, replayDevice())
	h, err := sqlite.NewHistory(ctx, a.db)
	if err != nil {
		t.Fatal(err)
	}
	child := replayProjection("child", a.point.At.Add(time.Hour), replayDevice())
	child.Manifest.Parent = a.point.ID
	child.Manifest.Refreshed = &ledger.Refreshed{}
	if err := h.Put(ctx, child); err != nil {
		t.Fatal(err)
	}
	policy := history.DefaultRetention()
	policy.DetailDays = 1
	if _, err := h.Prune(ctx, a.point.At.Add(24*time.Hour+time.Minute), policy, false); err != nil {
		t.Fatal(err)
	}
	if err := h.VerifyDetail(ctx, a.point); err != nil {
		t.Fatalf("expired checkpoint: %v", err)
	}
	if _, _, err := sqlite.LoadBatch(ctx, a.root, a.point); !errors.Is(err, ledger.ErrNoBatch) {
		t.Fatalf("expired parent: %v", err)
	}
	point := sqlite.BatchPoint{ID: child.Manifest.Batch, At: child.Manifest.At, Detail: true}
	if err := h.VerifyDetail(ctx, point); err != nil {
		t.Fatal(err)
	}
	l, _, err := sqlite.LoadBatch(ctx, a.root, point)
	if err != nil {
		t.Fatal(err)
	}
	d := l.Devices()[0]
	if len(d.L3.ARP) != 2 || len(d.L2.MACs) != 2 || d.System.Version != "one" {
		t.Fatal("lost inherited child evidence")
	}
	// A rotated parent may no longer supply references. Its file-backed child
	// must still be indexable from the supplied complete ledger.
	next := replayProjection("next", a.point.At.Add(2*time.Hour), replayDevice())
	next.Manifest.Parent = a.point.ID
	next.Manifest.Refreshed = &ledger.Refreshed{}
	if err := h.Put(ctx, next); err != nil {
		t.Fatal(err)
	}
	point.ID, point.At = next.Manifest.Batch, next.Manifest.At
	if err := h.VerifyDetail(ctx, point); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyDetailBeforePreservingLegacyAssets(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	a := publishRoutes(t, replayDevice())
	h, err := sqlite.NewHistory(ctx, a.db)
	if err != nil {
		t.Fatal(err)
	}
	other := replayDevice()
	other.System.Version = "two"
	if err := h.Put(ctx, replayProjection("other", a.point.At, other)); err != nil {
		t.Fatal(err)
	}
	if _, err := a.db.ExecContext(ctx, `DROP TABLE asset_observation; DROP TABLE asset_batch;
	UPDATE hist_member SET device=(SELECT device FROM hist_member WHERE batch='other') WHERE batch='route-a'`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Prune(ctx, a.point.At.AddDate(3, 0, 0), history.DefaultRetention(), false); !errors.Is(err, sqlite.ErrBatchConflict) {
		t.Fatalf("damaged model accepted for asset preservation: %v", err)
	}
	if p, found, err := h.SelectBatch(ctx, a.point.ID, time.Time{}); err != nil || !found || !p.Detail {
		t.Fatalf("damaged original was removed: %+v err=%v", p, err)
	}
}

func TestPutRejectsConflictingForwardingEvidence(t *testing.T) {
	t.Parallel()
	ctx, h := t.Context(), archiveForTest(t)
	d := replayDevice()
	p := replayProjection("first", d.Observed, d)
	p.Manifest.ForwardingDigests = map[string]evidence.Digest{d.Identity.Mgmt.String(): evidence.DigestOf([]byte("wrong"))}
	if err := h.Put(ctx, p); !errors.Is(err, sqlite.ErrBatchConflict) {
		t.Fatalf("inconsistent forwarding digest: %v", err)
	}
}

func TestAddressLookupRejectsWrongTableDimension(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	d := replayDevice()
	a := publishRoutes(t, d)
	h, err := sqlite.NewHistory(ctx, a.db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.db.ExecContext(ctx, "UPDATE hist_table SET dimension='mac' WHERE dimension='arp'"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.DeviceTable(ctx, a.point.ID, "edge", swtele.DimARP, netip.Addr{}, swtele.MAC{}); !errors.Is(err, sqlite.ErrBatchConflict) {
		t.Errorf("wrong dimension in device table: %v", err)
	}
	if _, err := h.Lookup(ctx, a.point.ID, d.L3.ARP[0].IP, swtele.MAC{}); !errors.Is(err, sqlite.ErrBatchConflict) {
		t.Errorf("wrong dimension in lookup: %v", err)
	}
}

func TestInheritedMemberRejectsSubstitutedParentReferences(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, damage string }{
		{"model", "UPDATE hist_member SET device=(SELECT device FROM hist_member WHERE batch='other') WHERE batch='route-a'"},
		{"arp", "UPDATE hist_member SET arp=(SELECT arp FROM hist_member WHERE batch='other') WHERE batch='route-a'"},
		{"fdb", "UPDATE hist_member SET fdb=(SELECT fdb FROM hist_member WHERE batch='other') WHERE batch='route-a'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			a := publishRoutes(t, replayDevice())
			h, err := sqlite.NewHistory(ctx, a.db)
			if err != nil {
				t.Fatal(err)
			}
			other := replayDevice()
			other.System.Version = "two"
			other.L3.ARP[0].VLAN = 101
			other.L2.MACs[0].VLAN = 101
			if err := h.Put(ctx, replayProjection("other", a.point.At, other)); err != nil {
				t.Fatal(err)
			}
			if _, err := a.db.ExecContext(ctx, tc.damage); err != nil {
				t.Fatal(err)
			}
			next := replayProjection("child", a.point.At.Add(time.Hour), replayDevice())
			next.Manifest.Parent = a.point.ID
			next.Manifest.Refreshed = &ledger.Refreshed{}
			if err := h.Put(ctx, next); !errors.Is(err, sqlite.ErrBatchConflict) {
				t.Fatalf("substituted parent reference propagated: %v", err)
			}
			if found, err := h.Has(ctx, next.Manifest.Batch); found || err != nil {
				t.Fatalf("inconsistent child committed: %v %v", found, err)
			}
		})
	}
}

func TestAddressLookupDetectsTruncatedCompleteTable(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	d := replayDevice()
	a := publishRoutes(t, d)
	h, err := sqlite.NewHistory(ctx, a.db)
	if err != nil {
		t.Fatal(err)
	}
	for _, dim := range []evidence.Dimension{swtele.DimARP, swtele.DimMAC} {
		if rows, err := h.DeviceEntries(ctx, a.point.ID, "edge", dim); err != nil || len(rows) != 2 {
			t.Fatalf("valid %s table got %d rows: %v", dim, len(rows), err)
		}
	}
	if _, err := a.db.ExecContext(ctx, "DELETE FROM hist_address WHERE ordinal=1"); err != nil {
		t.Fatal(err)
	}
	for _, dim := range []evidence.Dimension{swtele.DimARP, swtele.DimMAC} {
		if meta, rows, err := h.DeviceTable(ctx, a.point.ID, "edge", dim, netip.Addr{}, swtele.MAC{}); !errors.Is(err, sqlite.ErrBatchConflict) || meta.Coverage == evidence.StatusComplete || len(rows) > 0 {
			t.Errorf("truncated table %s reported as %s with %d rows: %v", dim, meta.Coverage, len(rows), err)
		}
		// A filtered seek must not load every row, nor claim a full digest check.
		if _, rows, err := h.DeviceTable(ctx, a.point.ID, "edge", dim, d.L3.ARP[0].IP, swtele.MAC{}); err != nil || len(rows) != 1 {
			t.Errorf("filtered seek %s got %d rows: %v", dim, len(rows), err)
		}
	}
}

func TestInheritedMemberPreservesEmptyTables(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	d := testRouteDevice("192.0.2.1")
	d.L3.ARP = []swtele.ARPEntry{}
	d.L2.MACs = []swtele.MACEntry{}
	a := publishRoutes(t, d)
	h, err := sqlite.NewHistory(ctx, a.db)
	if err != nil {
		t.Fatal(err)
	}
	// File JSON omits empty lists. Reopening the same model yields nil lists.
	child := replayProjection("child", a.point.At.Add(time.Hour), testRouteDevice("192.0.2.1"))
	child.Manifest.Parent = a.point.ID
	child.Manifest.Refreshed = &ledger.Refreshed{}
	if err := h.Put(ctx, child); err != nil {
		t.Fatal(err)
	}
	for _, dim := range []evidence.Dimension{swtele.DimARP, swtele.DimMAC} {
		meta, rows, err := h.DeviceTable(ctx, child.Manifest.Batch, d.Identity.Mgmt.String(), dim, netip.Addr{}, swtele.MAC{})
		if err != nil || len(rows) != 0 || meta.Coverage != evidence.StatusComplete {
			t.Fatalf("%s: valid empty table became unavailable: %+v %v", dim, meta, err)
		}
	}
}
