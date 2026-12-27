package observations_test

import (
	"database/sql"
	"net/netip"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	_ "modernc.org/sqlite" // Exercise the same driver as the application.

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/observations"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/overlay"
	"github.com/gatework/swtele/topology"
)

func imported(t *testing.T, kind overlay.Kind, outputs []capture.Output) overlay.Snapshot {
	t.Helper()
	dir := t.TempDir()
	c := capture.Capture{Host: netip.MustParseAddr("192.0.2.1"), Outputs: outputs}
	if err := snapshot.WriteDir(t.Context(), filepath.Join(dir, c.Host.String()), c); err != nil {
		t.Fatal(err)
	}
	s, err := observations.Read(t.Context(), kind, "campus", dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestFabricScope(t *testing.T) {
	t.Parallel()
	at := time.Now().UTC()
	s := imported(t, overlay.Fabric, []capture.Output{
		{Command: "show nve vni", RecordedAt: at, Raw: "Interface VNI Multicast-group State Mode Type [BD/VRF] Flags\nnve1 10100 UnicastBGP Up CP L2 [100] SA\nnve1 10200 UnicastBGP Up CP L2 [200] SA\n"},
		{Command: "show l2route evpn mac-ip all", RecordedAt: at, Raw: "Topology Mac Address Host IP Prod Flags Seq No Next-Hops\n100 0200.0000.0001 192.0.2.9 HMM L 0 Local\n100 0200.0000.0001 192.0.2.10 HMM L 0 Local\n200 0200.0000.0002 192.0.2.9 BGP R 4 198.51.100.40,198.51.100.41\n"},
		{Command: "show l2route evpn mac all", RecordedAt: at, Raw: "Topology Mac Address Prod Flags Seq No Next-Hops\n100 0200.0000.0001 Local L 0 Eth1/4\n200 0200.0000.0001 Local L 0 Eth1/5\n"},
	})
	ip := netip.MustParseAddr("192.0.2.9")
	if all := s.Lookup(ip, overlay.Scope{}); !all.Ambiguous || len(all.Matches) != 3 {
		t.Fatalf("unscoped %+v", all)
	}
	r := s.Lookup(ip, overlay.Scope{VNI: 10100})
	if r.Ambiguous || len(r.Matches) != 1 || len(r.Matches[0].Ports) != 1 || r.Matches[0].Ports[0].Port != "Eth1/4" {
		t.Fatalf("tenant %+v", r)
	}
	if r := s.Lookup(netip.MustParseAddr("192.0.2.10"), overlay.Scope{VLAN: 100}); len(r.Matches) != 1 || r.Matches[0].MAC != "02:00:00:00:00:01" {
		t.Fatalf("secondary IP %+v", r)
	}
	ctx := t.Context()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "facts.db")+"?_pragma=foreign_keys(ON)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := observations.Init(ctx, db); err != nil {
		t.Fatal(err)
	}
	if err := observations.SaveBatch(ctx, db, "sample", at, s); err != nil {
		t.Fatal(err)
	}
	targets, err := observations.BatchTargets(ctx, db, "sample", []string{ip.String(), "02:00:00:00:00:01", ip.String()})
	if err != nil {
		t.Fatal(err)
	}
	for _, scope := range []overlay.Scope{{}, {VNI: 10100}, {VLAN: 200}, {Origin: "another-origin"}} {
		want := s.Lookup(ip, scope, time.Minute)
		direct, err := observations.FindBatch(ctx, db, "sample", ip, scope, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		fromBatch := overlay.Locate(targets, ip, scope, time.Minute)
		if !reflect.DeepEqual(direct, want) || !reflect.DeepEqual(fromBatch, want) {
			t.Fatalf("scope %+v: direct=%+v batch=%+v want=%+v", scope, direct, fromBatch, want)
		}
	}
}

func TestWirelessAttachmentAndPublication(t *testing.T) {
	t.Parallel()
	at := time.Now().UTC()
	s := imported(t, overlay.Wireless, []capture.Output{
		{Command: "display wlan client verbose", RecordedAt: at, Raw: "Total number of clients: 1\n MAC address : 0200-0000-0010\n IPv4 address : 192.0.2.10\n IPv6 address : 2001:db8::10\n AP name : AP-1\n SSID : staff\n VLAN ID : 20\n"},
		{Command: "display wlan ap all verbose", RecordedAt: at.Add(-time.Hour), Raw: "Total number of APs: 1\nAP name : AP-1\nAP ID : 1\nState : Run\nMAC address : 0200-0000-0050\nIP address : 198.51.100.5\n"},
	})
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "archive.db")+"?_pragma=foreign_keys(ON)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := t.Context()
	if err := observations.Init(ctx, db); err != nil {
		t.Fatal(err)
	}
	for _, p := range []time.Time{at, at, at.Add(time.Hour)} {
		if err := observations.Save(ctx, db, p, s); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := observations.Prune(ctx, db, at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if ss, err := observations.Latest(ctx, db, at); err != nil || len(ss) != 0 {
		t.Fatalf("pruned version: %v, %v", ss, err)
	}
	if ss, err := observations.Exact(ctx, db, at.Add(time.Hour+time.Minute)); err != nil || len(ss) != 0 {
		t.Fatalf("future batch inherited previous external snapshot: %v, %v", ss, err)
	}
	partial, err := observations.FindExact(ctx, db, at.Add(time.Hour), netip.MustParseAddr("192.0.2.10"), overlay.Scope{}, time.Minute)
	if err != nil || len(partial.Matches) != 1 || len(partial.Matches[0].APs) != 0 {
		t.Fatalf("stale AP observation %+v, %v", partial, err)
	}
	r, err := observations.Find(ctx, db, at.Add(time.Hour), netip.MustParseAddr("2001:db8::10"), overlay.Scope{VLAN: 20})
	if err != nil || len(r.Matches) != 1 || len(r.Matches[0].APs) != 1 {
		t.Fatalf("wireless lookup: %+v, %v", r, err)
	}
	ap := r.Matches[0].APs[0]
	if err := observations.SaveBatch(ctx, db, "campus-inventory", at, s); err != nil {
		t.Fatal(err)
	}
	mac, err := swtele.ParseMAC("0200.0000.0010")
	if err != nil {
		t.Fatal(err)
	}
	station, err := observations.FindMACBatch(ctx, db, "campus-inventory", mac, overlay.Scope{VLAN: 20})
	if err != nil || len(station.Matches) != 2 || len(station.Matches[0].APs) != 1 || station.Matches[0].IP == station.Matches[1].IP {
		t.Fatalf("indexed station associations: %+v %v", station, err)
	}
	sw := swtele.New(device.Device{Mgmt: netip.MustParseAddr("192.0.2.2")}, at)
	power := swtele.AdvertisedPower{Requested: "12.0 W", Allocated: "13.0 W"}
	sw.Neighbors = []swtele.Neighbor{{MgmtAddr: ap.IP, LocalPort: "GE1/0/2"}, {MgmtAddr: ap.IP, LocalPort: "GE1/0/2", Power: power}}
	sw.Observe(swtele.DimNeighbors, evidence.StatusComplete)
	l := ledger.New("b", at, []*swtele.Device{sw})
	overlay.AttachAPs(&r, l, topology.Build(l))
	if hosts := r.Matches[0].APPorts; len(hosts) != 1 || hosts[0].Device != sw.Identity.Mgmt || hosts[0].Port != "GE1/0/2" || hosts[0].Power != power {
		t.Fatalf("AP cable %+v", r)
	}
	s.Bindings = slices.Clone(s.Bindings)
	s.Bindings[0].AP = "other"
	if err := observations.Save(ctx, db, at.Add(time.Hour), s); err == nil {
		t.Fatal("conflicting publication accepted")
	}
}

func TestEqualTimestampBatches(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	at := time.Now().UTC()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "lineage.db")+"?_pragma=foreign_keys(ON)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := observations.Init(ctx, db); err != nil {
		t.Fatal(err)
	}
	f := overlay.Snapshot{Kind: overlay.Fabric, Origin: "dc", At: at}
	g := f
	g.At = at.Add(-time.Hour)
	if err := observations.SaveBatch(ctx, db, "a", at, f); err != nil {
		t.Fatal(err)
	}
	if err := observations.SaveBatch(ctx, db, "b", at, g); err != nil {
		t.Fatal(err)
	}
	if err := observations.SaveBatch(ctx, db, "b", at, g); err != nil {
		t.Fatal(err)
	}
	newSource := f
	newSource.Origin = "extra-source"
	if err := observations.SaveBatchSources(ctx, db, "a", at, []overlay.Snapshot{newSource, g}); err == nil {
		t.Fatal("replaced frozen observation")
	}
	if snapshots, err := observations.Batch(ctx, db, "a"); err != nil || len(snapshots) != 1 || snapshots[0].Origin != f.Origin {
		t.Fatalf("partially visible publication: %v %v", snapshots, err)
	}

	if _, err := observations.Exact(ctx, db, at); err == nil {
		t.Fatal("ambiguous time accepted")
	}
	for _, x := range []struct {
		name string
		want time.Time
	}{{"a", f.At}, {"b", g.At}} {
		ss, err := observations.Batch(ctx, db, x.name)
		if err != nil || len(ss) != 1 || !ss[0].At.Equal(x.want) {
			t.Fatalf("batch %s: %+v %v", x.name, ss, err)
		}
	}
	if ss, err := observations.Batch(ctx, db, "c"); err != nil || len(ss) != 0 {
		t.Fatalf("empty batch leaked %+v %v", ss, err)
	}
}

func TestSourceSetCommitsTogether(t *testing.T) {
	t.Parallel()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "observations.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := t.Context()
	if err := observations.Init(ctx, db); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC()
	wlan := overlay.Snapshot{Kind: overlay.Wireless, Origin: "wlan", At: at}
	dc := overlay.Snapshot{Kind: overlay.Fabric, Origin: "dc", At: at}
	if err := observations.SaveBatch(ctx, db, "batch", at, wlan); err != nil {
		t.Fatal(err)
	}
	conflict := wlan
	conflict.At = at.Add(time.Hour)
	if err := observations.SaveBatchSources(ctx, db, "batch", at, []overlay.Snapshot{dc, conflict}); err == nil {
		t.Fatal("conflicting source replaced an immutable binding")
	}
	ss, err := observations.Batch(ctx, db, "batch")
	if err != nil || len(ss) != 1 || ss[0].Origin != wlan.Origin || !ss[0].At.Equal(at) {
		t.Fatalf("failed transaction left a partial batch: %+v %v", ss, err)
	}
	for range 2 {
		if err := observations.SaveBatchSources(ctx, db, "batch", at, []overlay.Snapshot{dc, wlan}); err != nil {
			t.Fatal(err)
		}
	}
	if err := observations.SaveBatchSources(ctx, db, "batch", at, []overlay.Snapshot{dc}); err == nil {
		t.Fatal("accepted a different source set for a bound batch")
	}
}
