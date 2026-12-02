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

	"github.com/gatework/netops/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"

	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/overlay"
)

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
		for _, dim := range []evidence.Dimension{swtele.DimSystem, swtele.DimARP, swtele.DimMAC} {
			d.Collect(dim, at)
			d.Observe(dim, evidence.StatusComplete)
		}
		d.L3.ARP = []swtele.ARPEntry{{IP: ip, MAC: hw, VLAN: 27, VRF: "blue"}}
		d.L2.MACs = []swtele.MACEntry{{MAC: hw, VLAN: 27, Kind: swtele.MACDynamic, Port: "GE1/0/1"}}
		if i == 1 {
			ids = append(ids, l.save(t, d))
			continue
		}
		binding := overlay.Binding{Evidence: overlay.Evidence{Device: host, At: at, Status: evidence.StatusComplete}, Scope: overlay.Scope{Origin: "lab", VRF: "blue", VNI: 5027}, IP: ip, MAC: hw.String(), Port: "Eth1/1"}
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
		var arp, fdb []workflow.AddressEvidence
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
	code := Run(t.Context(), []string{"ledger", "evpn", "--batch", ids[0], "--json"}, Env{Home: l.home, Stdout: &stdout, Stderr: &stderr})
	if code == 0 || !strings.Contains(stdout.String()+stderr.String(), "external observation evidence unavailable") {
		t.Fatalf("missing sidecar returned a definitive answer: exit %d, %s %s", code, &stdout, &stderr)
	}
	if err := os.Rename(sidecar+".saved", sidecar); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(l.store.Root(), "swtele.db")); !os.IsNotExist(err) {
		t.Fatalf("query created a database: %v", err)
	}
	var filled workflow.BackfillResult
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
	var empty []workflow.AddressEvidence
	l.run(t, 0, &empty, "ledger", "fdb", "--batch", ids[0], "--device", "edge", "--ip", "192.0.2.99")
	if len(empty) != 0 {
		t.Fatalf("unexpected FDB match: %v", empty)
	}
	var changes []workflow.HistoricalChange
	l.run(t, 0, &changes, "ledger", "changes", "--batch", ids[1], "--kind", "version")
	if len(changes) != 1 || changes[0].Previous != ids[0] || changes[0].Before != "old" || changes[0].After != "new" {
		t.Fatalf("changes: %+v", changes)
	}
	var risks []workflow.HistoricalRisk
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
		workflow.PruneResult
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
