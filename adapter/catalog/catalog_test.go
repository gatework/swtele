package catalog_test

import (
	"context"
	"database/sql"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/gatework/netops/v2/device"
	store "github.com/gatework/swtele/adapter/catalog"
)

func openStore(t *testing.T) *store.Store {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	s, err := store.Open(t.Context(), db, true)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestInventoryReconciliation(t *testing.T) {
	t.Parallel()
	s := openStore(t)
	ctx := t.Context()
	addr := netip.MustParseAddr("192.0.2.7")
	old := time.Unix(100, 0)
	sync := func(src string, d device.Device, at time.Time) {
		t.Helper()
		if _, err := s.Sync(ctx, src, []device.Device{d}, at); err != nil {
			t.Fatal(err)
		}
	}
	api := device.Device{Mgmt: addr, Name: "api", Vendor: "Cisco", Model: "A"}
	sync("netdisco", api, old)
	sync("yaml", device.Device{ID: "stable", Mgmt: addr, Name: "file"}, old)
	if err := s.EditDevice(ctx, "update", addr, []string{"site", "name"}, func(d *device.Device) { d.Site = "dc"; d.Name = "" }); err != nil {
		t.Fatal(err)
	}
	api.Model = "B"
	sync("netdisco", api, old.Add(time.Hour))
	api.Model = "obsolete"
	sync("netdisco", api, old)
	rows, err := s.Devices(ctx, false)
	if err != nil || len(rows) != 1 || rows[0].ID != "stable" || rows[0].Name != "" || rows[0].Model != "B" || rows[0].Site != "dc" {
		t.Fatalf("merged %+v: %v", rows, err)
	}
	dupe := device.Device{ID: "stable", Mgmt: netip.MustParseAddr("192.0.2.8")}
	if _, err := s.Sync(ctx, "netdisco", []device.Device{api, dupe}, old.Add(2*time.Hour)); err == nil {
		t.Fatal("duplicate id accepted")
	}
	rows, err = s.Devices(ctx, false)
	if err != nil || len(rows) != 1 || rows[0].Model != "B" {
		t.Fatalf("lost prior source on failed sync: %+v %v", rows, err)
	}
	if err := s.EditDevice(ctx, "remove", addr, nil, nil); err != nil {
		t.Fatal(err)
	}
	sync("netdisco", api, old.Add(3*time.Hour))
	rows, err = s.Devices(ctx, false)
	if err != nil || len(rows) != 0 {
		t.Fatalf("removed device reappeared: %+v %v", rows, err)
	}
}

func TestCatalogSnapshotBindingIntervals(t *testing.T) {
	t.Parallel()
	s := openStore(t)
	ctx := t.Context()
	at := time.Unix(100, 0)
	edit := func(action, typ, id string, patch func(*store.Object)) {
		t.Helper()
		if err := s.Edit(ctx, action, typ, id, patch, at); err != nil {
			t.Fatal(err)
		}
	}
	for _, scope := range []string{"a", "b"} {
		edit("add", "scope", scope, func(o *store.Object) { o.Kind = "cloud"; o.Fabric = scope })
		edit("add", "subnet", scope, func(o *store.Object) { o.Scope = scope; o.CIDR = "192.0.2.0/24" })
	}
	edit("add", "node", "router", func(o *store.Object) { o.Kind = "gateway"; o.Scope = "a" })
	edit("add", "subnet", "narrow", func(o *store.Object) {
		o.Scope = "a"
		o.CIDR = "::ffff:192.0.2.64/122"
		o.Gateway = "192.0.2.65"
		o.Node = "router"
		o.Interface = "Vlan42"
		o.VLAN = 42
		o.VNI = 50042
	})
	if err := s.Edit(ctx, "remove", "node", "router", nil, at); err == nil {
		t.Fatal("removed referenced node")
	}
	old := at
	at = at.Add(time.Hour)
	edit("remove", "subnet", "narrow", nil)
	edit("remove", "node", "router", nil)
	snap, err := s.Snapshot(ctx, old)
	if err != nil {
		t.Fatal(err)
	}
	addr := netip.MustParseAddr("192.0.2.71")
	if got := snap.FindSubnet("::ffff:192.0.2.71/122", "a"); len(got) != 1 || got[0].CIDR != "192.0.2.64/26" {
		t.Fatalf("mapped subnet lookup: %+v", got)
	}
	if got := snap.Match(addr, "a"); len(got) != 1 || got[0].VNI != 50042 || got[0].Gateway != "192.0.2.65" {
		t.Fatalf("old matches: %+v", got)
	}
	if got := snap.Match(addr, ""); len(got) != 2 {
		t.Fatalf("ambiguous IP: %+v", got)
	}
	snap, err = s.Snapshot(ctx, at)
	if err != nil {
		t.Fatal(err)
	}
	if got := snap.Match(addr, "a"); len(got) != 1 || got[0].ID != "a" {
		t.Fatalf("current matches: %+v", got)
	}
}

func TestInventoryOwnership(t *testing.T) {
	t.Parallel()
	s := openStore(t)
	ctx := t.Context()
	at := time.Unix(100, 0)
	a := netip.MustParseAddr("192.0.2.10")
	b := netip.MustParseAddr("192.0.2.11")
	edit := func(action string, addr netip.Addr) {
		t.Helper()
		if err := s.EditDevice(ctx, action, addr, []string{"site"}, func(d *device.Device) { d.Site = "lab" }); err != nil {
			t.Fatal(err)
		}
	}
	sync := func(source string, ds ...device.Device) {
		t.Helper()
		at = at.Add(time.Minute)
		if _, err := s.Sync(ctx, source, ds, at); err != nil {
			t.Fatal(err)
		}
	}
	list := func(want int) []store.DeviceEntry {
		t.Helper()
		rows, err := s.Devices(ctx, false)
		if err != nil || len(rows) != want {
			t.Fatalf("active inventory: %+v, want %d, error %v", rows, want, err)
		}
		return rows
	}
	edit("add", b)
	sync("netdisco", device.Device{Mgmt: a}, device.Device{Mgmt: b})
	sync("yaml", device.Device{Mgmt: a})
	edit("update", a)
	sync("netdisco")
	if rows := list(2); rows[0].Site != "lab" {
		t.Fatalf("lost fields while YAML still owns device: %+v", rows[0])
	}
	sync("yaml")
	if rows := list(1); rows[0].Mgmt != b {
		t.Fatalf("lost manually enrolled device: %+v", rows)
	}
	sync("netdisco", device.Device{Mgmt: a, Name: "replacement"})
	if rows := list(2); rows[0].Site != "" {
		t.Fatalf("replacement inherited retired identity: %+v", rows[0])
	}
	edit("remove", a)
	sync("netdisco")
	edit("restore", a)
	list(1)
	edit("add", a)
	list(2)
}

func TestSyncKeepsLatestSuccessfulRevision(t *testing.T) {
	t.Parallel()
	s := openStore(t)
	ctx := t.Context()
	old := time.Unix(100, 0)
	d := device.Device{Mgmt: netip.MustParseAddr("192.0.2.1")}
	for _, source := range []string{"yaml", "netdisco"} {
		for _, offset := range []time.Duration{0, 2 * time.Minute} {
			if _, err := s.Sync(ctx, source, []device.Device{d}, old.Add(offset)); err != nil {
				t.Fatal(err)
			}
		}
		got, err := s.Sync(ctx, source, nil, old.Add(time.Minute))
		if err != nil || !got.Superseded {
			t.Fatalf("%s older removal after unchanged sync: %+v %v", source, got, err)
		}
	}
}

// The first read sees a transient file version. A queued writer must re-read
// the actual file before publishing it as the active inventory.
func TestChangedYAMLRecheckedOnWrite(t *testing.T) {
	t.Parallel()
	s := openStore(t)
	d := device.Device{Mgmt: netip.MustParseAddr("192.0.2.1")}
	if _, err := s.Sync(t.Context(), "yaml", []device.Device{d}, time.Unix(100, 0)); err != nil {
		t.Fatal(err)
	}
	reads := 0
	err := s.RefreshYAML(t.Context(), func(context.Context) ([]device.Device, error) {
		reads++
		if reads == 1 {
			return nil, nil
		}
		return []device.Device{d}, nil
	})
	rows, listErr := s.Devices(t.Context(), false)
	if err != nil || listErr != nil || len(rows) != 1 || rows[0].Mgmt != d.Mgmt {
		t.Fatalf("queued file change replaced latest inventory: %+v %v %v", rows, err, listErr)
	}
}
