package operator_test

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/device"
	netop "github.com/gatework/netops/v2/operator"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/store"
	"github.com/gatework/swtele/operator"
)

func find(t *testing.T, ops []netop.Operation, id string) netop.Operation {
	t.Helper()
	for _, o := range ops {
		if o.ID == "swtele."+id {
			return o
		}
	}
	t.Fatalf("missing %s", id)
	return netop.Operation{}
}

func TestEnvironmentOperations(t *testing.T) {
	home, artifacts := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	scratch := t.TempDir()
	t.Setenv("TMPDIR", scratch)
	t.Setenv("GATEWORK_CONFIG_HOME", filepath.Join(home, "config"))
	t.Setenv("GATEWORK_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("GATEWORK_ENVIRONMENT", "other")
	ops := operator.OperationsForEnvironment("", artifacts)
	for _, o := range ops {
		fields, _ := o.InputSchema["properties"].(map[string]any)
		if fields["environment"] != nil {
			t.Fatalf("%s exposes environment override", o.ID)
		}
	}
	props, _ := find(t, ops, "locate").InputSchema["properties"].(map[string]any)
	for _, key := range []string{"targets", "scope", "vrf", "vni", "at", "exclude", "batch"} {
		if props[key] == nil {
			t.Fatalf("missing locate input %s", key)
		}
	}
	tests := []struct {
		id     string
		args   map[string]any
		status string
	}{
		{"settings.show", nil, "ok"},
		{"settings.show", map[string]any{"environment": "other"}, "invalid"},
		{"ledger.diff", map[string]any{"from": "../other"}, "invalid"},
		{"locate", map[string]any{"targets": []string{"--live"}}, "invalid"},
		{"locate", map[string]any{"targets": []string{"192.0.2.1"}, "target": "192.0.2.2"}, "invalid"},
		{"cache.import.preview", map[string]any{"file": "../outside"}, "invalid"},
		{"report.export", map[string]any{"format": "../../outside"}, "invalid"},
		{"settings.validate", map[string]any{"file": "linked.yml"}, "invalid"},
		{"settings.validate", map[string]any{"file": "settings.yml"}, "ok"},
	}
	if err := os.WriteFile(filepath.Join(artifacts, "settings.yml"), []byte("history_days: 19\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(artifacts, "settings.yml"), filepath.Join(artifacts, "linked.yml")); err != nil {
		t.Fatal(err)
	}
	for _, tc := range tests {
		got, err := find(t, ops, tc.id).Invoke(t.Context(), tc.args)
		if err != nil || got["status"] != tc.status {
			t.Fatalf("%s: %v %v", tc.id, got, err)
		}
		if entries, err := filepath.Glob(filepath.Join(scratch, "swtele-operation-*")); err != nil || len(entries) != 0 {
			t.Fatalf("%s left %d staging directories: %v", tc.id, len(entries), err)
		}
		if tc.id == "settings.validate" && tc.status == "ok" {
			body, err := json.Marshal(got)
			if err != nil || strings.Contains(string(body), "swtele-operation-") || !strings.Contains(string(body), "settings.yml") {
				t.Fatalf("settings receipt: %s %v", body, err)
			}
		}
	}
}

func TestHandoff(t *testing.T) {
	op := find(t, operator.OperationsForEnvironment("lab", t.TempDir()), "topology.link.add")
	if op.Effect != "operator_cli" {
		t.Fatalf("unsafe effect %q", op.Effect)
	}
	got, err := op.Invoke(t.Context(), map[string]any{"target": "U1", "kind": "physical", "from": "edge", "to": "core"})
	if err != nil || got["status"] != "requires_operator" {
		t.Fatal(got, err)
	}
	result, _ := got["result"].(map[string]any)
	command, _ := result["cli"].([]string)
	want := []string{"swtele", "topology", "link", "add", "--environment", "lab", "--from=edge", "--kind=physical", "--to=core", "--", "U1"}
	if !slices.Equal(command, want) {
		t.Fatal(command)
	}
}

func TestHandoffVNI(t *testing.T) {
	op := find(t, operator.OperationsForEnvironment("TARGET", t.TempDir()), "network.subnet.update")
	for _, value := range []any{float64(12000001), json.Number("1.2000001e+07"), int(12000001)} {
		doc, err := op.Invoke(t.Context(), map[string]any{"target": "clients", "vni": value})
		if err != nil {
			t.Fatal(err)
		}
		result, _ := doc["result"].(map[string]any)
		argv, _ := result["cli"].([]string)
		want := []string{"swtele", "network", "subnet", "update", "--environment", "TARGET", "--vni=12000001", "--", "clients"}
		if !slices.Equal(argv, want) {
			t.Fatalf("%T: %v", value, doc)
		}
	}
}

func TestCollectionReceiptSchemas(t *testing.T) {
	t.Parallel()
	ops := operator.OperationsForEnvironment("lab", t.TempDir())
	ready := []map[string]any{{"command": "locate", "ready": 1, "partial": 0}}
	receipt := map[string]any{"job": "swtele.watch", "started": "2026-12-03T00:00:00Z", "finished": "2026-12-03T00:00:01Z", "status": "succeeded"}
	for _, tc := range []struct {
		id     string
		result map[string]any
	}{
		{"collect", map[string]any{"collect": map[string]int{"collected": 1}, "import": map[string]int{"decoded": 1}, "readiness": ready, "sources": nil}},
		{"collect", map[string]any{"collect": map[string]int{"collected": 0}, "import": map[string]int{"decoded": 0}, "readiness": nil, "sources": nil}},
		{"collect", map[string]any{"reused": true, "path": "snapshots", "batch": "2026-12-03_00-00-00", "readiness": ready, "sources": []any{}}},
		{"collect.preview", map[string]any{"inventory_size": 0, "devices": []any{}, "sources": []any{}}},
		{"watch", map[string]any{"rounds": 1, "failed": 0, "receipts": []map[string]any{receipt}}},
	} {
		task := find(t, ops, tc.id)
		task.Invoke = func(context.Context, map[string]any) (map[string]any, error) {
			return map[string]any{"schema": task.ID + ".v1", "status": "ok", "result": tc.result, "evidence": []any{}, "issues": []any{}, "next_actions": []any{}}, nil
		}
		registry, err := netop.NewRegistry([]netop.Operation{task})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := registry.Call(t.Context(), task.ID, nil, netop.Grants{"collect": true}); err != nil {
			t.Errorf("%s native receipt rejected: %v", tc.id, err)
		}
	}
}

func TestRegistryInvokesPrivateSettingsAndExport(t *testing.T) {
	home, artifacts, scratch := t.TempDir(), t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("TMPDIR", scratch)
	t.Setenv("GATEWORK_CONFIG_HOME", filepath.Join(home, "config"))
	t.Setenv("GATEWORK_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("GATEWORK_ENVIRONMENT", "")
	t.Setenv("SWTELE_CONFIG", "")
	env := nboot.Env{App: "swtele", Home: home, Environ: nboot.Environ(os.Environ())}
	st, err := store.Open(env.ToolDir(""))
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	d := swtele.New(device.Device{Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "nxos"}, at)
	if _, err := st.Save(t.Context(), at, "test", []*swtele.Device{d}, nil); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(artifacts, "settings.yml"), []byte("history_days: 19\n"), 0600); err != nil {
		t.Fatal(err)
	}
	ops := operator.OperationsForEnvironment("", artifacts)
	registry, err := netop.NewRegistry([]netop.Operation{
		find(t, ops, "settings.validate"),
		find(t, ops, "report.export"),
		find(t, ops, "endpoints"),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		args map[string]any
	}{
		{name: "settings.validate", args: map[string]any{"file": "settings.yml"}},
		{name: "endpoints", args: map[string]any{"port": "GE1/0/1"}},
		{name: "report.export", args: map[string]any{"format": "markdown"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := registry.Call(
				t.Context(),
				"swtele."+tc.name,
				tc.args,
				netop.Grants{"plan": true, "save": true},
			)
			if err != nil || doc["status"] != "ok" {
				t.Fatalf("operation: %v %v", doc, err)
			}
			if entries, err := filepath.Glob(filepath.Join(scratch, "swtele-operation-*")); err != nil || len(entries) != 0 {
				t.Fatalf("left %d staging directories: %v", len(entries), err)
			}
			if tc.name == "report.export" {
				var result struct{ Artifacts []string }
				data, err := json.Marshal(doc)
				if err != nil || json.Unmarshal(data, &result) != nil || len(result.Artifacts) != 1 {
					t.Fatalf("export receipt: %v %v", doc, err)
				}
				ref := result.Artifacts[0]
				if !filepath.IsLocal(ref) {
					t.Fatalf("nonlocal artifact: %q", ref)
				}
				if info, err := os.Stat(filepath.Join(artifacts, ref)); err != nil || info.Size() == 0 {
					t.Fatalf("published artifact: %v", err)
				}
			}
		})
	}
}
