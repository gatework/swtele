package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/sqlite"
	"github.com/gatework/swtele/history"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/overlay"
)

func TestLocateAccessEquipment(t *testing.T) {
	t.Parallel()
	at := time.Now().UTC().Truncate(time.Second)
	ip := netip.MustParseAddr("192.0.2.11")
	apIP := netip.MustParseAddr("198.51.100.7")
	mac := swtele.MAC{2, 0, 0, 0, 0, 11}
	apMAC := swtele.MAC{2, 0, 0, 0, 0, 7}
	for _, tc := range []struct {
		name, level string
		sessions    []string
		when        time.Time
		multiport   bool
		apDevice    bool
		crossAC     bool
	}{
		{name: "AP uplink only", level: "ap_uplink"},
		{name: "AP management IP", level: "ap_device", apDevice: true},
		{name: "controller association", level: "wireless_ap", sessions: []string{"ap-west"}, when: at},
		{name: "earlier session", level: "ap_uplink", sessions: []string{"ap-west"}, when: at.Add(-24 * time.Hour)},
		{name: "same AP name on two controllers", level: "ambiguous", sessions: []string{"ap-west", "ap-west"}, when: at, crossAC: true},
		{name: "two reported APs", level: "ambiguous", sessions: []string{"ap-west", "ap-east"}, when: at},
		{name: "controller and switch disagree", level: "ambiguous", sessions: []string{"ap-east"}, when: at},
		{name: "two wired ports", level: "ambiguous", multiport: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fixture := newRiskLedger(t)
			d := swtele.New(device.Device{Name: "edge-switch", Mgmt: netip.MustParseAddr("192.0.2.1")}, at)
			d.Neighbors = []swtele.Neighbor{{
				LocalPort: "GE1/0/1", Protocol: "lldp", System: "ap-west", Port: "Ethernet1",
				MgmtAddr: apIP, ChassisMAC: apMAC, Capabilities: []string{"Bridge"}, SysDesc: "H3C WA6320-HI",
			}}
			eastIP := netip.MustParseAddr("198.51.100.8")
			d.Neighbors = append(d.Neighbors, swtele.Neighbor{
				LocalPort: "GE1/0/3", Protocol: "lldp", System: "ap-east", Port: "Ethernet1",
				MgmtAddr: eastIP, Capabilities: []string{"WLAN Access Point"},
			})
			query := ip
			if tc.apDevice {
				query = apIP
			}
			d.L3.ARP = []swtele.ARPEntry{{IP: query, MAC: mac, Interface: "Vlan-interface10", VLAN: 10}}
			d.L2.MACs = []swtele.MACEntry{{MAC: mac, Port: "GE1/0/1", VLAN: 10, Kind: swtele.MACDynamic}}
			if tc.multiport {
				d.L2.MACs = append(d.L2.MACs, swtele.MACEntry{MAC: mac, Port: "GE1/0/2", VLAN: 10, Kind: swtele.MACDynamic})
			}
			for _, dim := range []evidence.Dimension{swtele.DimARP, swtele.DimMAC, swtele.DimNeighbors} {
				d.Observe(dim, evidence.StatusComplete)
				d.Collect(dim, at)
			}
			m := ledger.Manifest{At: at, Source: "fixture", ObservationSkew: 30 * time.Minute}
			if len(tc.sessions) > 0 {
				ev := overlay.Evidence{Device: netip.MustParseAddr("198.51.100.1"), At: tc.when, Status: evidence.StatusComplete}
				s := overlay.Snapshot{Kind: overlay.Wireless, Origin: "campus", At: tc.when}
				for i, ap := range tc.sessions {
					if tc.crossAC && i > 0 {
						ev.Device = netip.MustParseAddr("198.51.100.2")
					}
					s.Bindings = append(s.Bindings, overlay.Binding{Origin: s.Origin, Evidence: ev, IP: ip, MAC: mac.String(), AP: ap, SSID: "office"})
				}
				s.APs = []overlay.AccessPoint{
					{Evidence: ev, Name: "ap-west", MAC: apMAC.String(), IP: apIP, State: "Run"},
					{Evidence: ev, Name: "ap-east", IP: eastIP, State: "Run"},
				}
				var err error
				m.External, err = json.Marshal([]overlay.Snapshot{s})
				if err != nil {
					t.Fatal(err)
				}
			}
			var err error
			if m, err = fixture.store.Publish(t.Context(), "", m, []*swtele.Device{d}, nil); err != nil {
				t.Fatal(err)
			}
			run := func(args ...string) string {
				t.Helper()
				var out, diag bytes.Buffer
				code := Run(t.Context(), args, Env{Home: fixture.home, Stdout: &out, Stderr: &diag})
				// Unconfirmed attachments and incomplete forwarding remain visible
				// in the v2 document with a partial outcome and exit code 1.
				if slices.Contains(args, "--json") && (args[0] == "path" || args[0] == "locate" && tc.level != "wireless_ap") {
					var doc struct{ Schema, Operation, Status string }
					if err := json.Unmarshal(out.Bytes(), &doc); err != nil || code != 1 || doc.Schema != "gatework.operation.v2" || doc.Operation != "swtele."+args[0] || doc.Status != "partial" {
						t.Fatalf("%v: expected partial, exit=%d status=%+v err=%v", args, code, doc, err)
					}
				} else if code != 0 {
					t.Fatalf("%v: exit %d, %s", args, code, &diag)
				}
				return out.String()
			}
			run("ledger", "backfill")
			var result struct{ Result []located }
			if err := json.Unmarshal([]byte(run("locate", query.String(), "--json")), &result); err != nil || len(result.Result) != 1 {
				t.Fatalf("decode location: %v, rows %d", err, len(result.Result))
			}
			answer := result.Result[0]
			if answer.Level != tc.level || len(answer.Access) == 0 {
				t.Fatalf("level %q, want %q: %+v", answer.Level, tc.level, answer)
			}
			if tc.crossAC {
				var macResult struct{ Result []located }
				if err := json.Unmarshal([]byte(run("locate", mac.String(), "--json")), &macResult); err != nil || len(macResult.Result) != 1 || macResult.Result[0].Level != "ambiguous" {
					t.Fatalf("cross-controller MAC lookup: %+v, %v", macResult, err)
				}
				writer, err := sqlite.OpenWriter(t.Context(), fixture.database())
				if err != nil {
					t.Fatal(err)
				}
				if _, err = writer.ExecContext(t.Context(), "DELETE FROM hist_endpoint WHERE batch=?", m.Batch); err != nil {
					t.Fatal(err)
				}
				if _, err = writer.ExecContext(t.Context(), "UPDATE hist_endpoint_revision SET revision=7 WHERE batch=?", m.Batch); err != nil {
					t.Fatal(err)
				}
				if err = writer.Close(); err != nil {
					t.Fatal(err)
				}
			}
			// Both-endpoint queries retain the same wired and wireless evidence
			// whether they load just the address rows or the full detail view.
			pathArgs := []string{"path", query.String(), d.Identity.Mgmt.String(), "--batch", m.Batch, "--json"}
			readPath := func(args []string) json.RawMessage {
				t.Helper()
				var doc struct{ Result json.RawMessage }
				if err := json.Unmarshal([]byte(run(args...)), &doc); err != nil || len(doc.Result) == 0 {
					t.Fatalf("decode path: %v", err)
				}
				return doc.Result
			}
			if lean, full := readPath(pathArgs), readPath(append(pathArgs, "--detail")); !bytes.Equal(lean, full) {
				t.Fatalf("targeted path differs from full view for %s", tc.level)
			}
			var endpoints struct {
				Schema, Operation string
				ResultVersion     int `json:"result_version"`
				Result            []locate.Sighting
			}
			if err := json.Unmarshal([]byte(run("endpoints", "--json")), &endpoints); err != nil || endpoints.Schema != "gatework.operation.v2" || endpoints.Operation != "swtele.endpoints" || endpoints.ResultVersion != 2 || len(endpoints.Result) != 1 || endpoints.Result[0].Level != tc.level {
				t.Fatalf("endpoints and locate disagree: %+v %v", endpoints, err)
			}
			for _, args := range [][]string{{"history", query.String(), "--json"}, {"history", query.String(), "--batch", m.Batch, "--json"}} {
				var history struct{ Result []locate.Record }
				if err := json.Unmarshal([]byte(run(args...)), &history); err != nil || len(history.Result) != 1 || history.Result[0].Place.Level != tc.level || !history.Result[0].Last.Equal(at) {
					t.Fatalf("history and locate disagree: %+v %v", history, err)
				}
				if tc.multiport && (len(history.Result[0].Place.Ports) != 2 || len(history.Result[0].Moves) != 0) {
					t.Fatalf("competing ports must remain one observation: %+v", history.Result[0])
				}
			}
			if tc.crossAC {
				var repaired struct{ Result history.BackfillResult }
				if err := json.Unmarshal([]byte(run("ledger", "backfill", "--json")), &repaired); err != nil || repaired.Result.Repaired != 1 {
					t.Fatalf("expected exactly one revision 7 repair: %+v %v", repaired, err)
				}
			}
			body := run("locate", query.String())
			if tc.multiport {
				if len(answer.Access) != 2 || !strings.Contains(body, "GE1/0/1") || !strings.Contains(body, "GE1/0/2") {
					t.Fatalf("competing wired ports: %s", body)
				}
				return
			}
			p, ok := answer.AccessPeer()
			if !ok || p.Kind != locate.PeerAP || p.Name != "ap-west" || p.Port != "Ethernet1" {
				t.Fatalf("wired AP observation: %+v", answer.Access)
			}
			for _, field := range []string{"edge-switch", "GE1/0/1", "ap-west", "Ethernet1", "H3C WA6320-HI"} {
				if !strings.Contains(body, field) {
					t.Errorf("default output missing %q: %s", field, body)
				}
			}
			if tc.level == "ap_uplink" && !strings.Contains(body, "无线关联待核实") {
				t.Errorf("AP uplink without a confirmed client session: %s", body)
			}
			if len(tc.sessions) == 0 && !tc.apDevice {
				csv := run("locate", query.String(), "192.0.2.99", "--format", "csv")
				if !strings.Contains(csv, "edge-switch") || !strings.Contains(csv, "ap-west") || !strings.Contains(csv, "Ethernet1") {
					t.Errorf("batch query omitted switch or AP: %s", csv)
				}
			}
			if tc.level == "wireless_ap" && !strings.Contains(body, "office") {
				t.Errorf("default output missing associated SSID: %s", body)
			}
		})
	}
}

// A late import with an earlier sample is knowable only from its publication on.
// The file sidecar, indexed publication and rotated archive must agree.
func TestEndpointHistoryPublicationBoundaries(t *testing.T) {
	t.Parallel()
	l := newRiskLedger(t)
	at := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	host := netip.MustParseAddr("192.0.2.1")
	client := netip.MustParseAddr("::ffff:192.0.2.11")
	mac := swtele.MAC{2, 0, 0, 0, 0, 11}
	publish := func(prev, ap string, publication, sampled time.Time) string {
		t.Helper()
		d := swtele.New(device.Device{Mgmt: host, Name: "edge"}, sampled)
		ev := overlay.Evidence{Device: netip.MustParseAddr("198.51.100.2"), At: sampled, Status: evidence.StatusComplete}
		snapshot := overlay.Snapshot{Kind: overlay.Wireless, Origin: "campus", At: sampled, Bindings: []overlay.Binding{{Evidence: ev, IP: client, MAC: mac.String(), AP: ap, SSID: "office"}}}
		body, err := json.Marshal([]overlay.Snapshot{snapshot})
		if err != nil {
			t.Fatal(err)
		}
		m, err := l.store.Publish(t.Context(), prev, ledger.Manifest{At: publication, Source: "fixture", ObservationSkew: 30 * time.Minute, External: body}, []*swtele.Device{d}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return m.Batch
	}
	// The wall clock runs backwards across publications. No earlier batch
	// can know the later AP change or the late import.
	first := publish("", "ap-1", at.Add(8*time.Minute), at)
	second := publish(first, "ap-2", at.Add(7*time.Minute), at.Add(5*time.Minute))
	last := publish(second, "late", at.Add(6*time.Minute), at.Add(-time.Minute))
	expect := func(batch, ap string, moves int, firstSample time.Time) {
		t.Helper()
		for _, target := range []string{client.String(), client.Unmap().String(), mac.String()} {
			var rows []locate.Record
			l.run(t, 0, &rows, "history", target, "--batch", batch, "--offline")
			if len(rows) != 1 {
				t.Fatalf("history %s %s: %+v", batch, target, rows)
			}
			row := rows[0]
			if row.IP != client.Unmap().String() || !row.First.Equal(firstSample) || len(row.Moves) != moves || len(row.Place.Associations) != 1 || row.Place.Associations[0].AP != ap {
				t.Fatalf("history %s %s: %+v", batch, target, row)
			}
		}
	}
	window := func() {
		t.Helper()
		var rows []locate.Sighting
		l.run(t, 0, &rows, "history", client.String(), "--from", at.Format(time.RFC3339), "--to", at.Add(5*time.Minute).Format(time.RFC3339), "--offline")
		if len(rows) != 1 || len(rows[0].Associations) != 1 || rows[0].Associations[0].AP != "ap-1" {
			t.Fatalf("half-open attachment window: %+v", rows)
		}
	}
	window()
	expect(first, "ap-1", 0, at)
	expect(second, "ap-2", 1, at)
	expect(last, "ap-2", 2, at.Add(-time.Minute))
	var hydrated history.BackfillResult
	l.run(t, 0, &hydrated, "ledger", "backfill")
	if hydrated.Indexed != 3 {
		t.Fatal(hydrated)
	}
	expect(first, "ap-1", 0, at)
	// Early schema-3 writers marked wired-only records with revision 3.
	// Replay the verified source on a read, and update it only on explicit backfill.
	writer, err := sqlite.OpenWriter(t.Context(), l.database())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = writer.ExecContext(t.Context(), "DELETE FROM hist_endpoint WHERE batch=?", first); err != nil {
		t.Fatal(err)
	}
	if _, err = writer.ExecContext(t.Context(), "UPDATE hist_endpoint_revision SET revision=3 WHERE batch=?", first); err != nil {
		t.Fatal(err)
	}
	if err = writer.Close(); err != nil {
		t.Fatal(err)
	}
	expect(first, "ap-1", 0, at)
	l.run(t, 0, &hydrated, "ledger", "backfill")
	if hydrated.Repaired != 1 {
		t.Fatalf("old wired-only projection: %+v", hydrated)
	}

	if n, err := l.store.Prune(t.Context(), 1); err != nil || n != 2 {
		t.Fatalf("rotate: %d, %v", n, err)
	}
	db := l.database()
	sign := func() [32]byte {
		t.Helper()
		b, err := os.ReadFile(db)
		if err != nil {
			t.Fatal(err)
		}
		return sha256.Sum256(b)
	}
	before := sign()
	window()
	expect(first, "ap-1", 0, at)
	expect(second, "ap-2", 1, at)
	expect(last, "ap-2", 2, at.Add(-time.Minute))
	var endpoints []endpointDTO
	l.run(t, 0, &endpoints, "endpoints", "--batch", first, "--moves-above", "0", "--offline")
	if len(endpoints) != 0 {
		t.Fatalf("first publication has no moves: %+v", endpoints)
	}
	l.run(t, 0, &endpoints, "endpoints", "--batch", second, "--subnet", "::ffff:192.0.2.0/120", "--moves-above", "0", "--offline")
	if len(endpoints) != 1 || endpoints[0].Moves != 1 || len(endpoints[0].Associations) != 1 || endpoints[0].Associations[0].AP != "ap-2" {
		t.Fatal(endpoints)
	}
	if after := sign(); after != before {
		t.Fatal("read-only replay changed SQLite")
	}
}

func TestIndexedPathKeepsPortCardinality(t *testing.T) {
	t.Parallel()
	fixture := newRiskLedger(t)
	at := time.Now().UTC().Truncate(time.Second)
	ip := netip.MustParseAddr("::ffff:192.0.2.88")
	host := netip.MustParseAddr("192.0.2.1")
	d := swtele.New(device.Device{ID: "edge", Mgmt: host, Name: "edge"}, at)
	port := "GE1/0/1"
	for i := byte(1); i <= 3; i++ {
		mac := swtele.MAC{2, 0, 0, 0, 0, i}
		d.L2.MACs = append(d.L2.MACs, swtele.MACEntry{MAC: mac, VLAN: 10, Port: port, Kind: swtele.MACDynamic})
		if i == 1 {
			d.L3.ARP = []swtele.ARPEntry{{IP: ip, MAC: mac, VLAN: 10}}
		}
	}
	for _, dim := range []evidence.Dimension{swtele.DimARP, swtele.DimMAC, swtele.DimNeighbors} {
		d.Observe(dim, evidence.StatusComplete)
		d.Collect(dim, at)
	}
	batch := fixture.save(t, d)
	var indexed history.BackfillResult
	fixture.run(t, 0, &indexed, "ledger", "backfill")
	check := func() {
		t.Helper()
		var list []located
		fixture.run(t, 0, &list, "locate", ip.Unmap().String(), "--select", "id=edge", "--batch", batch)
		if len(list) != 1 {
			t.Fatal(list)
		}
		ports := slices.Concat(list[0].Access, list[0].Candidates)
		if len(ports) != 1 || ports[0].MACs != 3 {
			t.Fatalf("selected address lost unrelated MACs on its port: %+v", list[0])
		}
		var lean, full json.RawMessage
		args := []string{"path", ip.String(), host.String(), "--batch", batch}
		fixture.run(t, 1, &lean, args...)
		fixture.run(t, 1, &full, append(args, "--detail")...)
		var observed struct {
			Status string  `json:"status"`
			From   located `json:"from"`
		}
		if err := json.Unmarshal(lean, &observed); err != nil || observed.Status != "partial" || observed.From.Confidence != locate.Shared ||
			len(observed.From.Access) != 1 || observed.From.Access[0].MACs != 3 {
			t.Fatalf("shared port reported as end-to-end delivery: %s (%v)", lean, err)
		}
		if !bytes.Equal(lean, full) {
			t.Fatalf("targeted path differs from full replay: %s / %s", lean, full)
		}
	}
	check()
	db, err := sqlite.OpenWriter(t.Context(), fixture.database())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(t.Context(), "UPDATE hist_address SET ip=? WHERE ip=?", ip.String(), ip.Unmap().String()); err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(t.Context(), "DELETE FROM hist_port"); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	check()
}
