package operator_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	netop "github.com/gatework/netops/v2/operator"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/store"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/operator"
)

func TestInspectionAccess(t *testing.T) {
	t.Parallel()
	ops := operator.OperationsForEnvironment("lab", t.TempDir())
	for _, task := range ops {
		for _, prefix := range []string{"doctor", "silence", "duty", "diagnose.", "triage."} {
			if strings.HasPrefix(task.ID, "swtele."+prefix) {
				t.Fatalf("local or online route published: %s", task.ID)
			}
		}
	}
	for _, id := range []string{"triage", "diagnose"} {
		task := find(t, ops, id)
		if grant, scope := task.ManagedAccess(); task.Effect != "read" || grant != "read" || scope != "environment" {
			t.Errorf("%s got %q %q %q", id, task.Effect, grant, scope)
		}
		base := map[string]any{}
		if id == "diagnose" {
			base["target"] = "edge"
		}
		argv, err := task.CommandLine(base)
		if err != nil || !strings.Contains(strings.Join(argv, " "), "--offline") {
			t.Fatalf("%s lacks offline binding: %v %v", id, argv, err)
		}
		r, err := netop.NewRegistry([]netop.Operation{task})
		if err != nil {
			t.Fatal(err)
		}
		bad := []map[string]any{
			{"environment": "other"}, {"live": true}, {"collect": true}, {"settings": "/dev/null"},
			{"limit": 0}, {"limit": 101}, {"offset": -1}, {"offset": 1}, {"batch": "../other"},
		}
		if id == "triage" {
			bad = append(bad, map[string]any{"offset": 2, "batch": "fixed"})
		} else {
			bad = append(bad, map[string]any{"compare": "../other"}, map[string]any{"target": "--collect"})
		}
		for _, values := range bad {
			args := maps.Clone(base)
			maps.Copy(args, values)
			if _, err := r.Call(t.Context(), task.ID, args, nil); !errors.Is(err, netop.ErrArguments) {
				t.Errorf("%s accepted %v: %v", id, args, err)
			}
			doc, err := task.Invoke(t.Context(), args)
			if err != nil || doc["status"] != "invalid" || doc["operation"] != task.ID {
				t.Fatalf("direct %s %v: %v %v", id, args, doc, err)
			}
		}
	}
}

func inspectionHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("GATEWORK_HOME", "")
	t.Setenv("GATEWORK_CONFIG_HOME", filepath.Join(home, "config"))
	t.Setenv("GATEWORK_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("GATEWORK_ENVIRONMENT", "")
	t.Setenv("SWTELE_CONFIG", "")
	return home
}

func inspectionFixture(t *testing.T, profile string) string {
	t.Helper()
	home := inspectionHome(t)
	if profile != "" {
		if err := os.Chmod(home, 0700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GATEWORK_HOME", home)
		t.Setenv("GATEWORK_CONFIG_HOME", "")
		t.Setenv("GATEWORK_DATA_HOME", "")
		t.Setenv("GATEWORK_ENVIRONMENT", "other")
		dir := filepath.Join(home, "environments", profile, "config")
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		for path, body := range map[string]string{
			filepath.Join(home, "gatework.yml"):   "layout_version: 4\n",
			filepath.Join(dir, "environment.yml"): "freshness: {runtime: 10m}\n",
			filepath.Join(dir, "swtele.yml"):      "{}\n",
		} {
			if err := os.WriteFile(path, []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	env := nboot.Env{App: "swtele", Home: home, Environ: nboot.Environ(os.Environ())}
	layout := store.CollectionLayout{Root: env.ToolDir(profile)}
	if profile != "" {
		layout.Batches = env.Paths(profile).Batches()
	}
	st, err := layout.Open(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	var batch string
	for i, state := range []swtele.State{swtele.StateUp, swtele.StateDown} {
		at := time.Date(2026, 1, 1, 0, i, 0, 0, time.UTC)
		var devices []*swtele.Device
		for n := range 23 {
			mgmt := netip.AddrFrom4([4]byte{192, 0, 2, byte(n + 1)})
			d := swtele.New(device.Device{Mgmt: mgmt, Name: fmt.Sprintf("core%02d", n), Role: "core"}, at)
			d.Observe(swtele.DimInterfaces, evidence.StatusComplete)
			d.Collect(swtele.DimInterfaces, at)
			p := d.Interfaces.Ensure("GE1/0/1")
			p.Kind, p.Admin, p.Oper = swtele.KindPhysical, swtele.StateUp, state
			devices = append(devices, d)
		}
		m, err := st.Save(t.Context(), at, "test", devices, nil)
		if err != nil {
			t.Fatal(err)
		}
		batch = m.Batch
	}
	return batch
}

type inspectionResponse struct {
	Status string
	Result struct {
		Batch, Cursor string
		Items         []workflow.DutyItem
		Issues        []struct {
			Finding struct{ Rule string }
		}
	}
	Evidence struct {
		Page struct {
			Limit, Total, Returned int
			Next                   int `json:"next_offset"`
		}
	}
	Actions []workflow.Action `json:"next_actions"`
}

func inspect(t *testing.T, reg *netop.Registry, id string, args map[string]any) inspectionResponse {
	t.Helper()
	doc, err := reg.Call(t.Context(), id, args, nil)
	if err != nil || doc["operation"] != id {
		t.Fatalf("%s %v: %v %v", id, args, doc, err)
	}
	raw, err := json.Marshal(doc)
	var response inspectionResponse
	if err != nil || json.Unmarshal(raw, &response) != nil || (response.Status != "ok" && response.Status != "partial") {
		t.Fatalf("%s: %s %v", id, raw, err)
	}
	for _, private := range []string{`"commands"`, `"receipt"`, `"remediation"`, `"verify_commands"`, "--batch"} {
		if strings.Contains(string(raw), private) {
			t.Fatalf("linked report exposed %s", private)
		}
	}
	return response
}

func TestInspectionRegistryWorkflow(t *testing.T) {
	batch := inspectionFixture(t, "")
	for _, ops := range [][]netop.Operation{operator.Operations(), operator.OperationsForEnvironment("", t.TempDir())} {
		reg, err := netop.NewRegistry(ops)
		if err != nil {
			t.Fatal(err)
		}
		first := inspect(t, reg, "swtele.triage", nil)
		if first.Result.Batch != batch || first.Result.Cursor == "" || len(first.Result.Items) != 20 || first.Evidence.Page.Next != 20 {
			t.Fatalf("unexpected first page: %+v", first)
		}
		tail := inspect(t, reg, "swtele.triage", map[string]any{"batch": batch, "cursor": first.Result.Cursor, "offset": 20})
		if len(tail.Result.Items) != 3 || tail.Evidence.Page.Next != 0 || tail.Evidence.Page.Total != 23 {
			t.Fatalf("unexpected last page: %+v", tail)
		}
		empty := inspect(t, reg, "swtele.triage", map[string]any{"batch": batch, "cursor": first.Result.Cursor, "offset": 23})
		if len(empty.Actions)+len(empty.Result.Items) != 0 {
			t.Fatalf("empty page suggests an unrelated action: %+v", empty)
		}
		stale, err := reg.Call(t.Context(), "swtele.triage", map[string]any{"batch": batch, "cursor": first.Result.Cursor, "offset": 20, "priority": "P0"}, nil)
		staleBody, _ := json.Marshal(stale)
		if err != nil || stale["status"] != "invalid" || !strings.Contains(string(staleBody), `"code":"revision_changed"`) {
			t.Fatalf("accepted changed query: %v %v", stale, err)
		}
		seen := map[string]bool{}
		for _, item := range slices.Concat(first.Result.Items, tail.Result.Items) {
			if seen[item.Key] || item.Priority != "P1" || item.Rule != "link.down" {
				t.Fatalf("duplicate or misranked item: %+v", item)
			}
			seen[item.Key] = true
		}
		action := first.Result.Items[0].Action
		if action.Operation != "swtele.diagnose" || action.Arguments["batch"] != batch {
			t.Fatal(action)
		}
		if len(first.Actions) != 1 || first.Actions[0].Operation != action.Operation || !reflect.DeepEqual(action.Arguments, first.Actions[0].Arguments) {
			t.Fatal("unexpected triage follow-up", first.Actions)
		}
		report := inspect(t, reg, action.Operation, action.Arguments)
		if report.Result.Batch != batch || len(report.Result.Issues) == 0 || report.Result.Issues[0].Finding.Rule != "link.down" ||
			report.Evidence.Page.Limit != 20 || len(report.Actions) == 0 || report.Status != "partial" {
			t.Fatalf("unexpected diagnosis: %+v", report)
		}
		for _, next := range report.Actions {
			if err := reg.ValidateArguments(next.Operation, next.Arguments); err != nil {
				t.Fatalf("unusable diagnostic action: %+v %v", next, err)
			}
			if next.Operation != "swtele.collect.preview" && next.Arguments["batch"] != batch {
				t.Fatalf("diagnostic action lost its batch: %+v", next)
			}
		}
	}
}

func TestInspectionManagedScope(t *testing.T) {
	batch := inspectionFixture(t, "lab")
	for _, bound := range []bool{true, false} {
		ops := operator.OperationsForEnvironment("lab", t.TempDir())
		args := map[string]any{
			"limit": 1, "select": []any{"ip=192.0.2.7"}, "exclude": []any{"ip=192.0.2.8"},
		}
		if !bound {
			ops = operator.Operations()
			args["environment"] = "lab"
		}
		reg, err := netop.NewRegistry(ops)
		if err != nil {
			t.Fatal(err)
		}
		first := inspect(t, reg, "swtele.triage", args)
		if first.Result.Batch != batch || len(first.Actions) != 1 || len(first.Result.Items) != 1 {
			t.Fatalf("missing scoped action: %+v", first)
		}
		next := first.Actions[0]
		if first.Evidence.Page.Total != 1 || next.Arguments["target"] != "192.0.2.7" ||
			!reflect.DeepEqual(args["select"], next.Arguments["select"]) || !reflect.DeepEqual(args["exclude"], next.Arguments["exclude"]) {
			t.Fatalf("scope changed: %+v", first)
		}
		if next.Arguments["environment"] != args["environment"] {
			t.Fatalf("wrong binding (bound=%t): %+v", bound, next)
		}
		report := inspect(t, reg, next.Operation, next.Arguments)
		if report.Result.Batch != batch || len(report.Actions) == 0 {
			t.Fatalf("wrong diagnostic scope: %+v", report)
		}
		for _, step := range report.Actions {
			if step.Arguments["environment"] != args["environment"] {
				t.Fatalf("wrong follow-up binding (bound=%t): %+v", bound, step)
			}
			if err := reg.ValidateArguments(step.Operation, step.Arguments); err != nil {
				t.Fatalf("invalid action: %+v %v", step, err)
			}
		}
	}
}

func TestInspectionNoLedger(t *testing.T) {
	home := inspectionHome(t)
	reg, err := netop.NewRegistry(operator.Operations())
	if err != nil {
		t.Fatal(err)
	}
	for id, args := range map[string]map[string]any{
		"swtele.triage":   nil,
		"swtele.diagnose": {"target": "192.0.2.1"},
	} {
		doc, err := reg.Call(t.Context(), id, args, nil)
		raw, _ := json.Marshal(doc)
		if err != nil || doc["status"] != "failed" || !strings.Contains(string(raw), `"code":"batch_unavailable"`) ||
			!strings.Contains(string(raw), `"next_actions":[]`) {
			t.Fatalf("empty environment: %s %v", raw, err)
		}
	}
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
		t.Fatalf("inspection initialized empty home: %v %v", entries, err)
	}
}

func TestDiagnosisSuggestsScopedPreview(t *testing.T) {
	home := inspectionHome(t)
	dir := filepath.Join(home, "config")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for file, body := range map[string]string{
		"swtele.yml":  "inventory: devices.yml\n",
		"devices.yml": "devices:\n  - {name: edge, mgmt: 192.0.2.1, platform: h3c}\n  - {name: core, mgmt: 192.0.2.2, platform: h3c}\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	env := nboot.Env{App: "swtele", Home: home, Environ: nboot.Environ(os.Environ())}
	st, err := store.Open(env.ToolDir(""))
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	d := swtele.New(device.Device{Mgmt: netip.MustParseAddr("192.0.2.1"), Name: "edge", Platform: "h3c"}, at)
	d.Observe(swtele.DimInterfaces, evidence.StatusComplete)
	d.Collect(swtele.DimInterfaces, at)
	p := d.Interfaces.Ensure("GE1/0/1")
	p.Kind, p.Admin, p.Oper = swtele.KindPhysical, swtele.StateUp, swtele.StateUp
	m, err := st.Save(t.Context(), at, "test", []*swtele.Device{d}, nil)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := netop.NewRegistry(operator.Operations())
	if err != nil {
		t.Fatal(err)
	}
	args := map[string]any{"target": "edge", "port": "GE1/0/1", "symptom": "slow", "limit": 1}
	rep := inspect(t, reg, "swtele.diagnose", args)
	if rep.Evidence.Page.Next != 1 || rep.Status != "partial" {
		t.Fatal(rep)
	}
	var previews int
	for _, action := range rep.Actions {
		if action.Operation == "swtele.refresh" {
			t.Fatal("diagnosis suggested a collection without preview")
		}
		if action.Operation != "swtele.collect.preview" {
			continue
		}
		previews++
		if action.Arguments["native-only"] != true || !reflect.DeepEqual(action.Arguments["select"], []any{"ip=192.0.2.1"}) {
			t.Fatal(action)
		}
		doc, err := reg.Call(t.Context(), action.Operation, action.Arguments, nil)
		if err != nil || doc["status"] != "ok" {
			t.Fatalf("preview failed: %+v %+v %v", action, doc, err)
		}
	}
	if previews != 1 {
		t.Fatalf("missing preview: %+v", rep.Actions)
	}
	args["batch"], args["offset"] = m.Batch, 1
	next := inspect(t, reg, "swtele.diagnose", args)
	if next.Result.Batch != m.Batch || next.Status != rep.Status || next.Evidence.Page.Total != rep.Evidence.Page.Total {
		t.Fatalf("unstable continuation: %+v", next)
	}
	for _, a := range next.Actions {
		if a.Operation == "swtele.collect.preview" {
			t.Fatal("historical read suggested a live preview")
		}
	}
	if latest, err := st.Latest(t.Context()); err != nil || latest != m.Batch {
		t.Fatalf("query changed ledger: %s %v", latest, err)
	}
}
