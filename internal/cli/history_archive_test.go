package cli

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/set"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/sqlite"
	"github.com/gatework/swtele/delta"
	"github.com/gatework/swtele/history"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/overlay"
)

func TestConfigPortDiffAndHistory(t *testing.T) {
	l := newRiskLedger(t)
	at := time.Date(2026, 1, 2, 10, 0, 0, 0, time.UTC)
	var batches []string
	for i := range 3 {
		d := counterSwitch(at.Add(time.Duration(i)*time.Hour), 1)
		collected := at.Add(time.Duration(min(i, 1))*time.Hour - time.Minute)
		d.Observe(swtele.DimConfig, evidence.StatusComplete)
		d.Collect(swtele.DimConfig, collected)
		d.Config = &swtele.DeviceConfig{At: collected, TimeBasis: "observation", Source: ledger.ConfigSourceExternal,
			Ports: map[string]*swtele.PortConfig{"GE1/0/1": {
				Mode: swtele.ModeTrunk, Desc: "private-note",
				Allowed: new(set.New(set.Range[int]{Min: 10 + i, Max: 20 + i})),
			}}}
		if i == 2 {
			d.Observe(swtele.DimNeighbors, evidence.StatusFailed)
		}
		batches = append(batches, l.save(t, d))
	}
	var diff delta.Comparison
	l.run(t, ExitOK, &diff, "ledger", "diff", batches[0], batches[1], "--kind", "config_port")
	if len(diff.Changes) != 1 || len(diff.Gaps) != 0 || diff.Changes[0].Added != "21" || diff.Changes[0].Removed != "10" {
		t.Fatalf("live diff: %+v", diff)
	}
	var filled history.BackfillResult
	l.run(t, ExitOK, &filled, "ledger", "backfill")
	var changes []history.Change
	l.run(t, ExitOK, &changes, "ledger", "changes", "--batch", batches[1], "--kind", "config_port")
	if len(changes) != 1 || changes[0].Previous != batches[0] || changes[0].Change != diff.Changes[0] {
		t.Fatalf("archived changes: %+v", changes)
	}
	l.run(t, ExitError, &diff, "ledger", "diff", batches[1], batches[2], "--kind", "config_port")
	var gaps []history.ComparisonGap
	l.run(t, ExitOK, &gaps, "ledger", "changes", "--batch", batches[2], "--kind", "config_port", "--gaps")
	if len(diff.Changes) != 0 || len(diff.Gaps) != 1 || len(gaps) != 1 || gaps[0].Gap != diff.Gaps[0] || gaps[0].Gap.Reason != "config_time_not_advanced" {
		t.Fatalf("live and archived gaps: %+v %+v", diff, gaps)
	}
	var stdout, stderr bytes.Buffer
	args := []string{"ledger", "changes", "--batch", batches[1], "--kind", "config_port"}
	code := Run(t.Context(), args, Env{Home: l.home, Stdout: &stdout, Stderr: &stderr})
	if code != ExitOK || !strings.Contains(stdout.String(), "新增 21") || !strings.Contains(stdout.String(), "移除 10") || strings.Contains(stdout.String(), "private-note") {
		t.Fatalf("archived table: exit=%d stdout=%s stderr=%s", code, &stdout, &stderr)
	}
}

// Exercise the public command dispatcher across file-only, SQLite-indexed, and expired evidence.
func TestHistoryArchiveCommands(t *testing.T) {
	l := newRiskLedger(t)
	at := time.Date(2020, 1, 2, 12, 0, 0, 0, time.UTC)
	host := netip.MustParseAddr("192.0.2.1")
	ip := netip.MustParseAddr("198.51.100.20")
	hw := swtele.MAC{2, 0, 0, 0, 0, 7}
	var ids []string
	for i := range 2 {
		at := at.Add(time.Duration(i) * time.Hour)
		d := counterSwitch(at, uint64(i))
		d.System.Version = []string{"old", "new"}[i]
		for _, dim := range []evidence.Dimension{swtele.DimSystem, swtele.DimVersion, swtele.DimARP, swtele.DimMAC} {
			d.Collect(dim, at)
			d.Observe(dim, evidence.StatusComplete)
		}
		d.L3.ARP = []swtele.ARPEntry{{IP: ip, MAC: hw, VLAN: 27, VRF: "blue"}}
		d.L2.MACs = []swtele.MACEntry{{MAC: hw, VLAN: 27, Kind: swtele.MACDynamic, Port: "GE1/0/1"}}
		if i == 1 {
			ids = append(ids, l.save(t, d))
			continue
		}
		binding := overlay.Binding{Device: host, At: at, Status: evidence.StatusComplete, Origin: "lab", VRF: "blue", VNI: 5027, IP: ip, MAC: hw.String(), Port: "Eth1/1"}
		snap := overlay.Snapshot{Kind: overlay.Fabric, Origin: "lab", At: at, Bindings: []overlay.Binding{binding}}

		body, err := json.Marshal([]overlay.Snapshot{snap})
		if err != nil {
			t.Fatal(err)
		}
		m, err := l.store.Publish(t.Context(), "", ledger.Manifest{At: at, External: body, ExternalDigest: evidence.DigestOf(body), AssessPolicy: json.RawMessage(`{"only_enabled":true}`)}, []*swtele.Device{d}, nil)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, m.Batch)
	}
	checkFacts := func() {
		t.Helper()
		var arp, fdb []history.AddressEvidence
		l.run(t, 0, &arp, "ledger", "arp", "--device", "edge", "--batch", ids[0], "--vrf", "blue")
		l.run(t, 0, &fdb, "ledger", "fdb", "--ip", ip.String(), "--vlan", "27", "--from", at.Format(time.RFC3339), "--to", at.Add(time.Hour).Format(time.RFC3339))
		if len(arp) != 1 || arp[0].ARP.IP != ip || arp[0].Coverage != evidence.StatusComplete || !arp[0].ObservedAt.Equal(at) || len(fdb) != 1 || fdb[0].FDB.MAC != hw || fdb[0].Batch != ids[0] {
			t.Fatalf("invalid table evidence: %+v %+v", arp, fdb)
		}
	}
	// Compare the same pinned public query before and after SQLite projection.
	readPath := func() json.RawMessage {
		t.Helper()
		var stdout, stderr bytes.Buffer
		code := Run(t.Context(), []string{"path", ip.String(), hw.String(), "--batch", ids[0], "--json"}, Env{Home: l.home, Stdout: &stdout, Stderr: &stderr})
		var doc struct{ Result json.RawMessage }
		if code > 1 || json.Unmarshal(stdout.Bytes(), &doc) != nil || len(doc.Result) == 0 || string(doc.Result) == "null" {
			t.Fatalf("pinned path: %d %s %s", code, stdout.String(), stderr.String())
		}
		return doc.Result
	}
	before := readPath()
	checkFacts()
	var evpn []overlay.Binding
	checkEVPN := func() {
		t.Helper()
		l.run(t, 0, &evpn, "ledger", "evpn", "--at", at.Format(time.RFC3339), "--fabric", "lab", "--vrf", "blue", "--ip", ip.String(), "--mac", hw.String(), "--vni", "5027")
		if len(evpn) != 1 || evpn[0].IP != ip || evpn[0].MAC != hw.String() {
			t.Fatalf("EVPN: %+v", evpn)
		}
	}
	checkEVPN()
	dir := filepath.Join(l.store.Root(), "ledger", ids[0])
	sidecar := filepath.Join(dir, "external.json")
	if err := os.Rename(sidecar, sidecar+".saved"); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := Run(t.Context(), []string{"ledger", "evpn", "--batch", ids[0]}, Env{Home: l.home, Stdout: &stdout, Stderr: &stderr})
	if code == 0 || !strings.Contains(stdout.String()+stderr.String(), "external observation evidence unavailable") {
		t.Fatalf("missing sidecar returned a definitive answer: exit %d, %s %s", code, &stdout, &stderr)
	}
	if err := os.Rename(sidecar+".saved", sidecar); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(l.database()); !os.IsNotExist(err) {
		t.Fatalf("query created a database: %v", err)
	}
	var filled history.BackfillResult
	l.run(t, 0, &filled, "ledger", "backfill")
	if filled.Indexed != 2 {
		t.Fatalf("backfill: %+v", filled)
	}
	l.run(t, 0, &filled, "ledger", "backfill")
	if filled.Indexed != 0 || filled.Skipped != 2 {
		t.Fatalf("repeat: %+v", filled)
	}
	checkFacts()
	if after := readPath(); !bytes.Equal(before, after) {
		t.Fatal("indexed path differs from file path")
	}
	var empty []history.AddressEvidence
	l.run(t, 0, &empty, "ledger", "fdb", "--batch", ids[0], "--device", "edge", "--ip", "192.0.2.99")
	if len(empty) != 0 {
		t.Fatalf("unexpected FDB match: %v", empty)
	}
	var changes []history.Change
	l.run(t, 0, &changes, "ledger", "changes", "--batch", ids[1], "--kind", "version")
	if len(changes) != 1 || changes[0].Previous != ids[0] || changes[0].Before != "old" || changes[0].After != "new" {
		t.Fatalf("changes: %+v", changes)
	}
	var risks []history.Risk
	l.run(t, 0, &risks, "risk", "history", "--batch", ids[0])
	if len(risks) != 1 || risks[0].Policy == "" || risks[0].PolicySource != "publication" || risks[0].Scope != "observed" {
		t.Fatalf("risk rows %+v", risks)
	}
	rotated := filepath.Join(l.store.Root(), "ledger", ".rotated")
	if err := os.Rename(dir, rotated); err != nil {
		t.Fatal(err)
	}
	checkEVPN()
	if err := os.Rename(rotated, dir); err != nil {
		t.Fatal(err)
	}
	l.run(t, 0, &evpn, "ledger", "evpn", "--batch", ids[1])
	if len(evpn) != 0 {
		t.Fatal("external evidence crossed batch boundary")
	}
	var prune struct {
		history.PruneResult
		DryRun bool `json:"dry_run"`
	}
	l.run(t, 0, &prune, "ledger", "prune", "--dry-run")
	if !prune.DryRun || prune.Details != 2 || prune.ExternalPublications != 1 || prune.Risks != 2 {
		t.Fatalf("preview: %+v", prune)
	}
	checkFacts()
	l.run(t, 0, &prune, "ledger", "prune")
	if prune.DryRun || prune.Details != 2 || prune.ExternalPublications != 1 || prune.Risks != 2 {
		t.Fatalf("prune: %+v", prune)
	}
	l.run(t, 0, &prune, "ledger", "prune", "--dry-run")
	if prune.Details != 0 || prune.Risks != 0 || prune.ExternalPublications != 0 {
		t.Fatalf("repeated prune: %+v", prune)
	}
}

func TestAddressTableCoverageAndReporter(t *testing.T) {
	l := newRiskLedger(t)
	at := time.Now().UTC().Truncate(time.Second)
	oldAt := at.AddDate(0, 0, -45)
	target := netip.MustParseAddr("198.51.100.20")
	mac := swtele.MAC{2, 0, 0, 0, 0, 1}
	other := swtele.MAC{2, 0, 0, 0, 0, 2}
	storeBatch := func(when time.Time, activeMAC swtele.MAC) string {
		newDevice := func(host, id, name string) *swtele.Device {
			return swtele.New(device.Device{Mgmt: netip.MustParseAddr(host), ID: id, Name: name}, when)
		}
		gw := newDevice("192.0.2.1", "router", "shared")
		leaf := newDevice("192.0.2.2", "switch", "shared")
		spare := newDevice("192.0.2.3", "spare", "switch") // shadows the leaf's stable ID with its name
		gw.L3.ARP = []swtele.ARPEntry{{IP: target, MAC: activeMAC}, {IP: target, MAC: other, Incomplete: true}}
		gw.Observe(swtele.DimARP, evidence.StatusComplete)
		gw.Collect(swtele.DimARP, when)
		gw.L2.MACs = []swtele.MACEntry{{MAC: mac, Port: "uplink"}}
		gw.Observe(swtele.DimMAC, evidence.StatusPartial)
		gw.Collect(swtele.DimMAC, when)
		leaf.L2.MACs = []swtele.MACEntry{{MAC: mac, Port: "GE1/0/1", VLAN: 80}, {MAC: other, Port: "GE1/0/2", VLAN: 81}}
		leaf.Observe(swtele.DimMAC, evidence.StatusComplete)
		leaf.Collect(swtele.DimMAC, when)
		leaf.Observe(swtele.DimARP, evidence.StatusFailed)
		spare.Observe(swtele.DimMAC, evidence.StatusComplete) // genuinely measured, empty
		spare.Collect(swtele.DimMAC, when)
		return l.save(t, gw, leaf, spare)
	}
	old := storeBatch(oldAt, other)
	current := storeBatch(at, mac)
	type document struct {
		Result    []history.AddressEvidence
		Freshness struct {
			Mode    string
			Tables  []history.TableEvidence
			Expired []string `json:"expired_batches"`
		}
	}
	query := func(t *testing.T, code int, args ...string) document {
		t.Helper()
		var stdout, stderr bytes.Buffer
		got := Run(t.Context(), append(args, "--offline", "--json"), Env{Home: l.home, Stdout: &stdout, Stderr: &stderr})
		if got != code {
			t.Fatalf("%v: exit %d, want %d: %s %s", args, got, code, &stdout, &stderr)
		}
		var doc document
		if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
			t.Fatalf("%v: invalid JSON: %v; %s", args, err, &stderr)
		}
		return doc
	}
	check := func(t *testing.T) {
		t.Helper()
		for _, tc := range []struct {
			name, kind, owner string
			options           []string
			coverage          evidence.Status
			rows, code        int
			id                string
		}{
			{"lookup from peer ARP", "fdb", "::ffff:192.0.2.2", []string{"--ip", target.String()}, evidence.StatusComplete, 1, 0, "switch"},
			{"stable ID before display name", "fdb", "switch", []string{"--mac", mac.String()}, evidence.StatusComplete, 1, 0, "switch"},
			{"IP and MAC intersect", "fdb", "switch", []string{"--ip", target.String(), "--mac", other.String()}, evidence.StatusComplete, 0, 0, "switch"},
			{"measured empty FDB", "fdb", "spare", nil, evidence.StatusComplete, 0, 0, "spare"},
			{"no ARP measurement", "arp", "spare", []string{"--ip", target.String()}, evidence.StatusNotRequested, 0, 1, "spare"},
			{"failed ARP command", "arp", "switch", []string{"--ip", target.String()}, evidence.StatusFailed, 0, 1, "switch"},
			{"partial FDB retains matched rows", "fdb", "router", []string{"--mac", mac.String()}, evidence.StatusPartial, 1, 1, "router"},
			{"confined ARP lookup", "arp", "router", []string{"--ip", target.String(), "--mac", mac.String()}, evidence.StatusComplete, 1, 0, "router"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				args := append([]string{"ledger", tc.kind, "--batch", current, "--device", tc.owner}, tc.options...)
				doc := query(t, tc.code, args...)
				if doc.Result == nil || len(doc.Result) != tc.rows || doc.Freshness.Mode != "ledger" || len(doc.Freshness.Tables) != 1 {
					t.Fatalf("%v: %+v", args, doc)
				}
				m := doc.Freshness.Tables[0]
				if m.Batch != current || m.DeviceID != tc.id || m.Coverage != tc.coverage || m.Mgmt == "" || (tc.coverage == evidence.StatusComplete && !m.ObservedAt.Equal(at)) {
					t.Fatalf("wrong table observation %+v", m)
				}
				for _, r := range doc.Result {
					if r.DeviceID != tc.id || r.Batch != current || r.FDB != nil && r.FDB.MAC != mac || r.ARP != nil && r.ARP.MAC != mac {
						t.Fatalf("wrong matching row %+v", r)
					}
				}
			})
		}
		var out, diag bytes.Buffer
		args := []string{"ledger", "fdb", "--offline", "--batch", current, "--device", "SHARED", "--ip", target.String()}
		if n := Run(t.Context(), args, Env{Home: l.home, Stdout: &out, Stderr: &diag}); n != 1 || !strings.Contains(diag.String(), "不唯一") {
			t.Fatalf("ambiguous reporter returned %d: %s %s", n, &out, &diag)
		}
		out.Reset()
		diag.Reset()
		var missing struct {
			Schema, Operation string
			Issues            []struct{ Code string }
		}
		if n := Run(t.Context(), []string{"ledger", "arp", "--batch", current, "--offline", "--device", "missing", "--ip", target.String(), "--json"}, Env{Home: l.home, Stdout: &out, Stderr: &diag}); n != 1 || json.Unmarshal(out.Bytes(), &missing) != nil || missing.Schema != "gatework.operation.v2" || missing.Operation != "swtele.ledger.arp" || len(missing.Issues) != 1 || missing.Issues[0].Code != "device_unavailable" || strings.Contains(diag.String(), "missing") {
			t.Fatalf("missing reporter returned %d: %s %s", n, &out, &diag)
		}
		prior := query(t, 0, "ledger", "fdb", "--batch", old, "--device", "switch", "--ip", target.String())
		if len(prior.Result) != 1 || prior.Result[0].FDB.MAC != other {
			t.Fatal("IP binding crossed batches", prior)
		}
	}
	t.Run("file", check)
	if _, err := os.Stat(l.database()); !os.IsNotExist(err) {
		t.Fatalf("offline file queries created database: %v", err)
	}
	var fill history.BackfillResult
	l.run(t, 0, &fill, "ledger", "backfill")
	t.Run("SQLite", check)
	var prune history.PruneResult
	l.run(t, 0, &prune, "ledger", "prune")
	win := query(t, 1, "ledger", "fdb", "--device", "switch", "--ip", target.String(), "--from", oldAt.Add(-time.Hour).Format(time.RFC3339))
	if len(win.Result) != 1 || win.Result[0].Batch != current || len(win.Freshness.Tables) != 1 || win.Freshness.Tables[0].Batch != current || len(win.Freshness.Expired) != 1 || win.Freshness.Expired[0] != old {
		t.Fatalf("expired and empty evidence conflated: %+v", win)
	}
	var out, diag bytes.Buffer
	if code := Run(t.Context(), []string{"ledger", "arp", "--offline", "--batch", old, "--device", "switch"}, Env{Home: l.home, Stdout: &out, Stderr: &diag}); code != 2 || !strings.Contains(diag.String(), "裁剪") {
		t.Fatalf("expired fixed batch: %d %s %s", code, &out, &diag)
	}
}

func TestIndexedPathRejectsAnotherManifest(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	host := netip.MustParseAddr("192.0.2.1")
	batch := l.save(t, swtele.New(device.Device{ID: "edge", Mgmt: host}, time.Now().UTC()))
	var result history.BackfillResult
	l.run(t, 0, &result, "ledger", "backfill")

	db, err := sqlite.OpenWriter(t.Context(), l.database())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(t.Context(), "UPDATE hist_batch SET manifest=json_set(CAST(manifest AS TEXT),'$.source','other') WHERE batch=?", batch); err != nil {
		t.Fatal(err)
	}
	var out, diag bytes.Buffer
	code := Run(t.Context(), []string{"path", "192.0.2.2", "192.0.2.3", "--batch", batch}, Env{Home: l.home, Stdout: &out, Stderr: &diag})
	if code == 0 || out.Len() != 0 || !strings.Contains(diag.String(), "所选台账不一致") {
		t.Fatalf("path accepted divergent file and archive evidence: exit %d, stdout %s, stderr %s", code, &out, &diag)
	}
}
