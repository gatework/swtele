package cli_test

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	nboot "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/store"
	"github.com/gatework/swtele/internal/cli"
	"github.com/gatework/swtele/topology"
)

func TestTopologyAndDiscoverySelectedEvidence(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	st, err := store.Open(nboot.Env{App: "swtele", Home: home}.DataDir())
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	build := func(name, addr string) *swtele.Device {
		d := swtele.New(device.Device{Name: name, Mgmt: netip.MustParseAddr(addr)}, at)
		d.Observe(swtele.DimNeighbors, evidence.StatusComplete)
		return d
	}
	leaf, agg, core := build("leaf", "192.0.2.1"), build("agg", "192.0.2.2"), build("core", "192.0.2.3")
	see := func(d *swtele.Device, port, remotePort, name, addr string) {
		p := d.Interfaces.Ensure(port)
		p.Kind, p.Oper = swtele.KindPhysical, swtele.StateUp
		d.Neighbors = append(d.Neighbors, swtele.Neighbor{LocalPort: port, Port: remotePort, System: name,
			MgmtAddr: netip.MustParseAddr(addr), Protocol: "lldp", Capabilities: []string{"Bridge"}})
	}
	see(leaf, "GE1", "GE1", "agg", "192.0.2.2")
	see(agg, "GE1", "GE1", "leaf", "192.0.2.1")
	see(agg, "GE2", "GE1", "core", "192.0.2.3")
	see(core, "GE1", "GE2", "agg", "192.0.2.2")
	see(leaf, "GE2", "GE1", "spare", "192.0.2.9")
	see(agg, "GE3", "GE2", "spare", "192.0.2.9")
	see(core, "GE2", "GE1", "spare", "192.0.2.10")
	_, err = st.Save(t.Context(), at, "", []*swtele.Device{leaf, agg, core}, nil)
	if err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) string {
		t.Helper()
		var out, diag bytes.Buffer
		rc := cli.Run(t.Context(), args, cli.Env{Home: home, Stdout: &out, Stderr: &diag})
		if rc != 0 {
			t.Fatalf("%v: exit %d, %s", args, rc, &diag)
		}
		return out.String()
	}
	for hops, want := range map[string]int{"1": 1, "2": 2} {
		var doc struct {
			Schema string
			Result []struct {
				From, To struct{ Device, Port, Mgmt string }
				State    string
			}
		}
		if err := json.Unmarshal([]byte(run("topology", "leaf", "--hops", hops, "--state", "confirmed", "--json")), &doc); err != nil || doc.Schema != "swtele.topology.v2" || len(doc.Result) != want {
			t.Fatalf("hops %s: %d rows, %v", hops, len(doc.Result), err)
		}
		for _, r := range doc.Result {
			if r.From.Mgmt == "" || r.To.Mgmt == "" || r.From.Device == "" || r.To.Port == "" || r.State != "confirmed" {
				t.Fatalf("incomplete link: %+v", r)
			}
		}
	}
	var found struct {
		Schema string
		Result []struct {
			topology.Candidate
			Observers []struct{ Device, Port string } `json:"seen_by"`
		}
	}
	if err := json.Unmarshal([]byte(run("discover", "leaf", "--json")), &found); err != nil || found.Schema != "swtele.discover.v2" || len(found.Result) != 1 ||
		found.Result[0].Mgmt.String() != "192.0.2.9" || len(found.Result[0].Observers) != 1 || found.Result[0].Observers[0].Device != "leaf" {
		t.Fatalf("unexpected discovery evidence: %+v (%v)", found, err)
	}
	for _, format := range []string{"mermaid", "dot"} {
		all := run("topology", "--state", "unmanaged", "--format", format)
		limited := run("topology", "--state", "unmanaged", "--sort", "本端", "--limit", "1", "--format", format)
		if format == "dot" {
			if strings.Count(all, `[label="spare"]`) != 2 || strings.Count(limited, " -- ") != 1 {
				t.Fatalf("DOT: %s / %s", all, limited)
			}
		} else {
			ids := map[string]bool{}
			for line := range strings.SplitSeq(all, "\n") {
				if prefix, ok := strings.CutSuffix(line, `["spare"]`); ok {
					fields := strings.Fields(prefix)
					ids[fields[len(fields)-1]] = true
				}
			}
			if len(ids) != 2 || strings.Count(limited, "-.-") != 1 {
				t.Fatalf("Mermaid: %s / %s", all, limited)
			}
		}
	}
	yaml := run("discover", "--sort", "管理地址", "--desc-order", "--limit", "1", "--format", "yaml")
	if !strings.Contains(yaml, "devices:\n") || !strings.Contains(yaml, "mgmt: 192.0.2.10") || strings.Contains(yaml, "192.0.2.9") {
		t.Fatalf("limited inventory export: %s", yaml)
	}
}
