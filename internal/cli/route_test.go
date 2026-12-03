package cli_test

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/capture"
	nsnap "github.com/gatework/netops/store/snapshot"
	"github.com/gatework/swtele/internal/cli"
	"github.com/gatework/swtele/query"
)

func TestRouteFromNativeSnapshot(t *testing.T) {
	t.Parallel()
	home, src := t.TempDir(), t.TempDir()
	const host = "192.0.2.1"
	writeEnvironment(t, home, "devices:\n  - {id: edge1, mgmt: 192.0.2.1, platform: nxos}\n")
	at := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	c := capture.Capture{Host: netip.MustParseAddr(host), Prompt: "lab#", Outputs: []capture.Output{
		{Command: "show ip route vrf all", RecordedAt: at, Raw: `IP Route Table for VRF "default"
'*' denotes best ucast next-hop
0.0.0.0/0, ubest/mbest: 1/0
    *via 192.0.2.2, Eth1/2, [1/0], 1d, static
203.0.113.0/24, ubest/mbest: 1/0
    *via 192.0.2.3, Eth1/1, [110/1], 1d, ospf-1, intra
`},
		{Command: "show interface", RecordedAt: at, Raw: "Ethernet1/1 is up\nadmin state is up, Dedicated Interface\n"},
	}}
	if err := nsnap.WriteDir(t.Context(), filepath.Join(src, host), c); err != nil {
		t.Fatal(err)
	}
	snap := importSnapshot(t, home, src, "")
	build := runDocument(t, home, 0, "ledger", "build", "--snapshot", snap)
	var b struct{ Batch struct{ Batch string } }
	if err := json.Unmarshal(build.Result, &b); err != nil || b.Batch.Batch == "" {
		t.Fatalf("missing batch: %v", err)
	}
	doc := runDocument(t, home, 0, "route", "203.0.113.8", "--batch", b.Batch.Batch, "--select", "id=edge1", "--vrf", "default")
	var rows []query.RouteRow
	if err := json.Unmarshal(doc.Result, &rows); err != nil || len(rows) != 1 {
		t.Fatalf("route result: %v %+v", err, rows)
	}
	r := rows[0]
	if r.Status != "matched" || r.Source != "rib" || r.Mgmt != c.Host || r.VRF != "default" || r.Prefix.String() != "203.0.113.0/24" ||
		r.NextHop.Address.String() != "192.0.2.3" || r.LogicalPort != "Ethernet1/1" || len(r.PhysicalPorts) != 1 || r.PhysicalPorts[0].Name != r.LogicalPort {
		t.Fatalf("route from native evidence: %+v", r)
	}
	for _, tc := range []struct {
		flags []string
		full  bool
	}{{}, {[]string{"--detail"}, true}, {[]string{"--limit", "1"}, true}, {[]string{"--format", "csv"}, true}} {
		var out, diag bytes.Buffer
		args := append([]string{"route", "203.0.113.8", "--batch", b.Batch.Batch}, tc.flags...)
		code := cli.Run(t.Context(), args, cli.Env{Home: home, Stdout: &out, Stderr: &diag})
		if code != 0 || !strings.Contains(out.String(), "203.0.113.0/24") || !strings.Contains(out.String(), "192.0.2.3") ||
			strings.Contains(out.String(), "物理口及邻居") != tc.full {
			t.Errorf("%v: exit %d, %s%s", args, code, &out, &diag)
		}
	}
	// A successful shell response with a missing ECMP leg must no longer
	// answer from its broader default route, or from the prior complete batch.
	c.Outputs[0].RecordedAt = at.Add(time.Second)
	c.Outputs[0].Raw += "198.51.100.0/24, ubest/mbest: 2/0\n    *via 192.0.2.4, Eth1/1, [1/0], 1d, static\n"
	if err := nsnap.WriteDir(t.Context(), filepath.Join(src, host), c); err != nil {
		t.Fatal(err)
	}
	snap = importSnapshot(t, home, src, "")
	broken := runDocument(t, home, 1, "ledger", "build", "--snapshot", snap)
	var partial struct {
		Batch   struct{ Batch string }
		Partial []string
	}
	if err := json.Unmarshal(broken.Result, &partial); err != nil || len(partial.Partial) != 1 || partial.Partial[0] != host {
		t.Fatalf("missing partial batch: %v", err)
	}
	doc = runDocument(t, home, 1, "route", "198.51.100.1", "--batch", partial.Batch.Batch)
	var unavailable []query.RouteRow
	if err := json.Unmarshal(doc.Result, &unavailable); err != nil || len(unavailable) != 1 || unavailable[0].Status != "unavailable" || unavailable[0].Prefix.IsValid() {
		t.Fatalf("truncated route evidence: %v %+v", err, unavailable)
	}
}
