package operator_test

import (
	"encoding/json"
	"errors"
	"maps"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	netop "github.com/gatework/netops/v2/operator"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/store"
	"github.com/gatework/swtele/diagnosis"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/operator"
)

func TestAtomicReadContract(t *testing.T) {
	t.Parallel()
	ops := operator.OperationsForEnvironment("lab", t.TempDir())
	for _, id := range []string{"measurement", "dependencies", "redundancy", "impact"} {
		task := find(t, ops, id)
		if grant, scope := task.ManagedAccess(); task.Effect != "read" || grant != "read" || scope != "environment" {
			t.Errorf("%s: %q %q %q", id, task.Effect, grant, scope)
		}
		reg, err := netop.NewRegistry([]netop.Operation{task})
		if err != nil {
			t.Fatal(err)
		}
		args := map[string]any{"target": "192.0.2.2"}
		bad := []map[string]any{
			{"environment": "prod"}, {"live": true}, {"collect": true}, {"target": "--collect"}, {"settings": "/dev/null"},
			{"device-key": "unknown"}, {"batch": "../other"}, {"select": "role=core"}, {"exclude": "site=lab"},
		}
		if id == "measurement" {
			args["metric"] = "cpu"
			bad = append(bad, map[string]any{"metric": "crc"}, map[string]any{"port": "GE1/0/1"}, map[string]any{"compare": "../other"}, map[string]any{"metric": "other"})
		} else {
			bad = append(bad, map[string]any{"limit": 0}, map[string]any{"limit": 101}, map[string]any{"offset": 1}, map[string]any{"depth": 4}, map[string]any{"direction": "unknown"})
		}
		if id == "impact" {
			bad = append(bad, map[string]any{"each-member": true, "port": "Po1"}, map[string]any{"maintenance": true, "each-member": true}, map[string]any{"vlan": 10}, map[string]any{"maintenance": true, "depth": 2}, map[string]any{"maintenance": true, "vlan": 4095})
		}
		line, err := task.CommandLine(args)
		if err != nil || !strings.Contains(strings.Join(line, " "), "--offline") {
			t.Fatalf("unexpected binding %s %v %v", id, line, err)
		}
		for _, extra := range bad {
			req := maps.Clone(args)
			maps.Copy(req, extra)
			if _, err := reg.Call(t.Context(), task.ID, req, nil); !errors.Is(err, netop.ErrArguments) {
				t.Errorf("registry %s accepted %v: %v", id, extra, err)
			}
			if doc, err := task.Invoke(t.Context(), req); err != nil || doc["status"] != "invalid" || doc["operation"] != task.ID {
				t.Errorf("direct %s accepted %v: %v %v", id, extra, doc, err)
			}
		}
	}
}

func TestAtomicReadInsufficientEvidence(t *testing.T) {
	batch := inspectionFixture(t, "")
	for _, ops := range [][]netop.Operation{operator.Operations(), operator.OperationsForEnvironment("", t.TempDir())} {
		reg, err := netop.NewRegistry(ops)
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{"swtele.dependencies", "swtele.redundancy", "swtele.impact", "swtele.measurement"} {
			args := map[string]any{"target": "192.0.2.2", "batch": batch}
			if id == "swtele.measurement" {
				args["metric"] = "crc"
				args["port"] = "GE1/0/1"
			}
			doc, err := reg.Call(t.Context(), id, args, nil)
			if err != nil || doc["operation"] != id || doc["status"] != "partial" {
				t.Fatalf("expected a gap for %s: %v %v", id, doc, err)
			}
			if err := reg.ValidateResult(id, doc); err != nil {
				t.Fatalf("invalid %s response: %v", id, err)
			}
			data, err := json.Marshal(doc["result"])
			var payload struct {
				Batch   string
				Current workflow.MeasurementSample
				Gaps    []string
			}
			if err != nil || json.Unmarshal(data, &payload) != nil || len(payload.Gaps) == 0 || (payload.Batch != batch && payload.Current.Batch != batch) || payload.Current.Counter != nil {
				t.Errorf("unsubstantiated result %s: %s", id, data)
			}
		}
	}
}

func TestAtomicNetworkPagination(t *testing.T) {
	env := nboot.Env{App: "swtele", Home: inspectionHome(t), Environ: nboot.Environ(os.Environ())}
	layout := store.CollectionLayout{Root: env.ToolDir("")}
	st, err := layout.Open(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	unit := func(n byte, role string) *swtele.Device {
		d := swtele.New(device.Device{Mgmt: netip.AddrFrom4([4]byte{192, 0, 2, n}), Name: "s" + strconv.Itoa(int(n)), Role: role}, at)
		for _, dim := range []evidence.Dimension{swtele.DimInterfaces, swtele.DimNeighbors, swtele.DimMAC} {
			d.Observe(dim, evidence.StatusComplete)
			d.Collect(dim, at)
		}
		return d
	}
	core := unit(1, "core")
	devs := []*swtele.Device{core}
	for n := range 2 {
		p := "GE1/0/" + strconv.Itoa(n+1)
		x := unit(byte(n+2), "access")
		devs = append(devs, x)
		for _, pair := range [][2]*swtele.Device{{core, x}, {x, core}} {
			d, peer := pair[0], pair[1]
			d.Interfaces.Ensure(p).Kind = swtele.KindPhysical
			d.Neighbors = append(d.Neighbors, swtele.Neighbor{LocalPort: p, System: peer.Name(), Port: p, Protocol: "lldp"})
		}
	}
	m, err := st.Save(t.Context(), at, "test", devs, nil)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := netop.NewRegistry(operator.OperationsForEnvironment("", t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"swtele.dependencies", "swtele.impact"} {
		in := map[string]any{"target": "s1", "device-key": swtele.ObservationKey(core.Identity), "limit": 1}
		for n := range 2 {
			doc, err := reg.Call(t.Context(), id, in, nil)
			if err != nil || doc["status"] != "ok" {
				t.Fatalf("%s %+v %v", id, doc, err)
			}
			if err := reg.ValidateResult(id, doc); err != nil {
				t.Fatal(err)
			}
			var out struct {
				Evidence struct {
					Page struct {
						Total, Returned int
						Next            int `json:"next_offset"`
					}
				}
				Result struct {
					Batch   string
					Devices int
					Items   []struct {
						Mgmt string
						To   workflow.NetworkEnd
					}
				}
			}
			data, err := json.Marshal(doc)
			if err != nil || json.Unmarshal(data, &out) != nil || len(out.Result.Items) != 1 || out.Result.Batch != m.Batch || out.Evidence.Page.Total != 2 || out.Evidence.Page.Returned != 1 || out.Evidence.Page.Next != 1-n {
				t.Fatalf("inconsistent page %s", data)
			}
			row := out.Result.Items[0]
			expected := devs[n+1].Identity.Mgmt.String()
			if id == "swtele.impact" && (row.Mgmt != expected || out.Result.Devices != 2) || id == "swtele.dependencies" && (row.To.Mgmt != expected || row.To.Batch != m.Batch) {
				t.Fatalf("page crossed identity: %s", data)
			}
			opaque := maps.Clone(in)
			delete(opaque, "target")
			opaque["batch"] = m.Batch
			doc, err = reg.Call(t.Context(), id, opaque, nil)
			if err != nil || doc["status"] != "ok" {
				t.Fatalf("key-only %s: %+v %v", id, doc, err)
			}
			assertKeyResult(t, doc, swtele.ObservationKey(core.Identity), swtele.ObservationKey(devs[n+1].Identity), `"role":"access"`)
			in["batch"], in["offset"] = out.Result.Batch, out.Evidence.Page.Next
		}
	}
}

// Validate the JSON arguments that a client can replay, including actions
// that are not exercised by the two-switch transport fixture.
func TestAtomicDiagnosticActionContracts(t *testing.T) {
	t.Parallel()
	var report diagnosis.Report
	for _, ref := range []diagnosis.EvidenceRef{
		{Mgmt: "192.0.2.1", Port: "GE1/0/1", Rule: "link.down"},
		{Mgmt: "192.0.2.2", Port: "GE1/0/1", Rule: "lag.member_unselected"},
		{Mgmt: "192.0.2.3", Rule: "stack.member_lost"},
		{Mgmt: "192.0.2.4", Rule: "routing.peer_down"},
		{Mgmt: "192.0.2.5", Rule: "health.cpu", Metrics: []string{"cpu", "mem", "temp"}},
		{Mgmt: "192.0.2.6", Port: "GE1/0/1", Rule: "counters.error_growth", Metrics: []string{"crc", "errors", "discards", "giants", "runts", "output_errors"}},
		{Mgmt: "192.0.2.7", Port: "GE1/0/1", Rule: "optics.rx_power", Metrics: []string{"rx", "util"}},
	} {
		report.Hypotheses = append(report.Hypotheses, diagnosis.Hypothesis{SupportRef: ref})
	}
	for _, bound := range []bool{false, true} {
		ops := operator.Operations()
		if bound {
			ops = operator.OperationsForEnvironment("lab", t.TempDir())
		}
		reg, err := netop.NewRegistry(ops)
		if err != nil {
			t.Fatal(err)
		}
		reads := map[string]bool{}
		for _, op := range ops {
			reads[op.ID] = op.Effect == "read"
		}
		for _, to := range []string{"", "192.0.2.11"} {
			const batch = "2026-12-28_21-00-00"
			steps := workflow.DiagnosticSteps(diagnosis.Request{To: to}, "192.0.2.10", batch, "2026-12-28_20-00-00", nil, report, false)
			for _, step := range steps {
				switch step.Operation {
				case "measurement", "impact", "dependencies", "redundancy":
					step.DeviceKey = string(evidence.DigestString("fixture"))
				}
				a := step.Action(nil)
				if !bound {
					a.Arguments["environment"] = "lab"
				}
				data, err := json.Marshal(a.Arguments)
				var args map[string]any
				if err != nil || json.Unmarshal(data, &args) != nil || !reads[a.Operation] || args["batch"] != batch {
					t.Fatalf("unexpected action: %+v", a)
				}
				if err := reg.ValidateArguments(a.Operation, args); err != nil {
					t.Errorf("bound=%v %s: %v", bound, a.Operation, err)
				}
			}
		}
	}
}

func TestAtomicKeyOnlyCatalogs(t *testing.T) {
	first, last, key := configFixture(t)
	for _, ops := range [][]netop.Operation{operator.Operations(), operator.OperationsForEnvironment("", t.TempDir())} {
		reg, err := netop.NewRegistry(ops)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"intent", "drift", "measurement", "dependencies", "impact", "redundancy"} {
			task := find(t, ops, name)
			args := map[string]any{"device-key": key, "batch": last, "port": "GE1/0/1"}
			switch name {
			case "intent":
				args["compare"] = first
			case "measurement":
				args["metric"], args["compare"] = "crc", first
			}
			scoped := task.WithDeviceAuthorization(t.Context(), func(string, device.Device) bool { return true })
			if _, err := reg.Call(scoped, task.ID, args, nil); !errors.Is(err, netop.ErrDenied) {
				t.Fatalf("device-scoped call to %s: %v", task.ID, err)
			}
			argv, err := task.CommandLine(args)
			if err != nil || !strings.Contains(strings.Join(argv, " "), "--device-key="+key) || strings.Contains(strings.Join(argv, " "), "--target") {
				t.Fatalf("unusable key-only action %s: %v %v", task.ID, argv, err)
			}
			doc, err := reg.Call(t.Context(), task.ID, args, nil)
			if err != nil || doc["status"] != "ok" && doc["status"] != "partial" {
				t.Fatalf("failed key-only read %s: %v %v", task.ID, doc, err)
			}
			if err := reg.ValidateResult(task.ID, doc); err != nil {
				t.Fatal(err)
			}
			assertKeyResult(t, doc, key, last)
			for _, field := range []string{"batch", "device-key"} {
				in := maps.Clone(args)
				delete(in, field)
				if err := reg.ValidateArguments(task.ID, in); !errors.Is(err, netop.ErrArguments) {
					t.Fatalf("%s allowed missing %s: %v", task.ID, field, err)
				}
				if doc, err := task.Invoke(t.Context(), in); err != nil || doc["status"] != "invalid" {
					t.Fatalf("%s accepted missing %s: %v %v", task.ID, field, doc, err)
				}
			}
		}
	}
}

func assertKeyResult(t *testing.T, doc map[string]any, values ...string) {
	t.Helper()
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range values {
		if !strings.Contains(string(data), want) {
			t.Fatalf("missing %s: %s", want, data)
		}
	}
	for _, private := range []string{"192.0.2.", "198.51.100.", "PRIVATE", `"mgmt"`, `"target"`, `"environment"`} {
		if strings.Contains(string(data), private) {
			t.Fatalf("unsafe projection: %s", data)
		}
	}
	if !strings.Contains(string(data), `"next_actions":[]`) {
		t.Fatalf("unsafe action: %s", data)
	}
}
