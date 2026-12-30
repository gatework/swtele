package cli_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	nsnap "github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/store"
	"github.com/gatework/swtele/internal/cli"
	"github.com/gatework/swtele/query"
)

func TestFirstRouteWithoutNamedEnvironment(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	config := filepath.Join(home, ".gatework")
	if err := os.MkdirAll(config, 0700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"swtele.yml": "inventory: devices.yml\n",
		"devices.yml": "devices:\n" +
			"  - {id: edge, mgmt: 192.0.2.1, platform: nxos}\n" +
			"  - {id: excluded, mgmt: 192.0.2.2, platform: nxos}\n" +
			"  - {id: unsupported, mgmt: 192.0.2.3, platform: unknown}\n",
	} {
		if err := os.WriteFile(filepath.Join(config, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	const destination = "203.0.113.8"
	root := (nboot.Env{App: "swtele", Home: home}).ToolDir("")
	// Fixed history must not fall back to a current device; offline must
	// leave an empty filesystem untouched even with valid inventory.
	for _, flags := range [][]string{{"--batch", "missing"}, {"--offline"}} {
		doc := runDocument(t, home, 1, append([]string{"route", destination}, flags...)...)
		for _, d := range doc.Freshness.Devices {
			if d.Attempt != nil || d.Refreshed || d.Skipped == cache.SkipNoCredentials {
				t.Fatalf("%v attempted collection for %s", flags, d.Device.ID)
			}
		}
		if _, err := os.Stat(root); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%v created %s: %v", flags, root, err)
		}
	}

	// Ordinary route lookup requires a published fleet even when the current
	// inventory exists. Explicit offline lookup may use the local command cache.
	var coldOut, coldErr bytes.Buffer
	rc := cli.Run(t.Context(), []string{"route", destination}, cli.Env{Home: home, Stdout: &coldOut, Stderr: &coldErr})
	if rc != 1 || !strings.Contains(coldErr.String(), "swtele collect --all --dry-run") {
		t.Fatalf("cold read: exit %d, %s", rc, &coldErr)
	}
	id := device.Device{ID: "edge", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "nxos"}
	inv, _ := device.New([]device.Device{id})
	at := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	c := capture.Capture{Host: id.Mgmt, Prompt: "edge#", Outputs: []capture.Output{
		{Command: "show ip route vrf all", RecordedAt: at, Raw: "IP Route Table for VRF \"default\"\n" +
			"203.0.113.0/24, ubest/mbest: 1/0\n    *via 192.0.2.254, Eth1/1, [1/0], 1d, static\n"},
		{Command: "show interface", RecordedAt: at, Raw: "Ethernet1/1 is up\nadmin state is up, Dedicated Interface\n"},
		{Command: "show interface status", RecordedAt: at, Raw: "Port  Name  Status  Vlan  Duplex  Speed  Type\n"},
		{Command: "show interface description", RecordedAt: at, Raw: "Interface  Description\n"},
		{Command: "show interface status err-disabled", RecordedAt: at, Raw: "Port  Name  Status  Reason\n"},
	}}
	if err := nsnap.NewFleet(root, inv).MergeCommands(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	for _, flag := range [][]string{{"--offline"}} {
		doc := runDocument(t, home, 1, append([]string{"route", destination, "--select", "id=edge"}, flag...)...)
		var rows []query.RouteRow
		if err := json.Unmarshal(doc.Result, &rows); err != nil || len(rows) != 1 {
			t.Fatalf("cached route, flags %v: %v, rows=%+v", flag, err, rows)
		}
		row := rows[0]
		for _, receipt := range doc.Freshness.Devices[0].Receipt.Dimensions {
			if receipt.Dimension == swtele.DimOSPF || receipt.Dimension == swtele.DimBGP {
				t.Fatalf("missing optional peers entered route freshness (%v): %+v", flag, receipt)
			}
		}
		if row.Mgmt != id.Mgmt || row.Destination != netip.MustParseAddr(destination) || row.Status != "matched" ||
			row.Prefix.String() != "203.0.113.0/24" || row.LogicalPort != "Ethernet1/1" || !row.ObservedAt.Equal(at) {
			t.Fatalf("cached route, flags %v: %+v", flag, row)
		}
	}
	for _, tc := range []struct {
		ip      string
		flags   []string
		code    int
		warning bool
	}{
		{destination, nil, 0, true},
		{"198.51.100.8", nil, 1, false},
		{destination, []string{"--format", "json"}, 1, false},
	} {
		var out, diag bytes.Buffer
		args := append([]string{"route", tc.ip, "--offline"}, tc.flags...)
		rc := cli.Run(t.Context(), args, cli.Env{Home: home, Stdout: &out, Stderr: &diag})
		if len(tc.flags) > 0 {
			var doc struct {
				RequestID string `json:"request_id"`
				Status    string `json:"status"`
			}
			var log struct {
				RequestID string `json:"request_id"`
				Issue     string `json:"issue"`
			}
			if rc != tc.code || json.Unmarshal(out.Bytes(), &doc) != nil || doc.Status != "partial" || doc.RequestID == "" ||
				json.Unmarshal(diag.Bytes(), &log) != nil || log.Issue != "operation_failed" || log.RequestID != doc.RequestID {
				t.Errorf("partial machine route: %d %s%s", rc, &out, &diag)
			}
			continue
		}
		if rc != tc.code || strings.Count(diag.String(), "2/2 台设备") != 1 ||
			strings.Contains(diag.String(), "错误：") == tc.warning {
			t.Errorf("route %s %v: exit %d, stderr %s", tc.ip, tc.flags, rc, &diag)
		}
		if tc.warning && !strings.Contains(out.String(), "203.0.113.0/24") {
			t.Errorf("route with partial fleet lost its matched prefix: %s", &out)
		}
	}
	pinned := runDocument(t, home, 1, "route", destination, "--batch", "missing")
	if len(pinned.Freshness.Devices) != 0 || len(pinned.Result) != 0 && string(pinned.Result) != "null" {
		t.Fatal("missing historical batch answered from the current runtime cache")
	}
	live := runDocument(t, home, 1, "route", destination, "--select", "id=edge", "--live")
	if live.Freshness.Mode != "live" || len(live.Freshness.Devices) != 1 || live.Freshness.Devices[0].Device.ID != id.ID ||
		live.Freshness.Devices[0].Failure == "" || string(live.Result) != "null" {
		t.Fatalf("live lookup answered from stored evidence: %+v", live)
	}
}

func TestFirstRouteWithEmptyInventory(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	doc := runDocument(t, home, 1, "route", "203.0.113.8")
	if len(doc.Freshness.Devices) != 0 || len(doc.Result) != 0 && string(doc.Result) != "null" {
		t.Fatal("route target was treated as an inventory device")
	}
}

func TestLedgerRouteCountsMissingAndPartialDevices(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	st, err := store.Open((nboot.Env{App: "swtele", Home: home}).ToolDir(""))
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Add(-time.Minute)
	d := swtele.New(device.Device{ID: "edge", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "nxos"}, at)
	d.Observe(swtele.DimForwarding, evidence.StatusComplete)
	d.Collect(swtele.DimForwarding, at)
	d.L3.Forwarding = []swtele.ForwardingTable{{VRF: "default", Family: "ipv4", ObservedAt: at, Coverage: evidence.StatusComplete,
		Entries: []swtele.ForwardingEntry{{Prefix: netip.MustParsePrefix("203.0.113.0/24"), Selected: swtele.Some(true),
			NextHops: []swtele.NextHop{{Action: "recursive", Address: netip.MustParseAddr("198.51.100.1")}}}},
	}}
	partial := swtele.New(device.Device{ID: "partial", Mgmt: netip.MustParseAddr("192.0.2.2"), Platform: "nxos"}, at)
	partial.Observe(swtele.DimInterfaces, evidence.StatusPartial)
	partial.Observe(swtele.DimARP, evidence.StatusFailed)
	m, err := st.Save(t.Context(), at, "", []*swtele.Device{d, partial}, []string{"192.0.2.3"})
	if err != nil {
		t.Fatal(err)
	}
	for _, flags := range [][]string{nil, {"--batch", m.Batch}} {
		var out, diag bytes.Buffer
		args := append([]string{"route", "203.0.113.8"}, flags...)
		rc := cli.Run(t.Context(), args, cli.Env{Home: home, Stdout: &out, Stderr: &diag})
		if rc != 0 || strings.Count(diag.String(), "2/3 台设备的采集证据不完整") != 1 ||
			!strings.Contains(out.String(), "203.0.113.0/24") {
			t.Errorf("historical LPM with unresolved next hop: exit %d, stderr %s, stdout %s", rc, &diag, &out)
		}
	}
	doc := runDocument(t, home, 1, "route", "203.0.113.8", "--batch", m.Batch)
	if len(doc.Freshness.Devices) != 3 {
		t.Fatalf("JSON lost device receipts: %+v", doc.Freshness.Devices)
	}
}
