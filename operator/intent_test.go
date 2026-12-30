package operator_test

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	netop "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/set"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/store"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/operator"
)

func configFixture(t *testing.T) (string, string, string) {
	t.Helper()
	env := nboot.Env{App: "swtele", Home: inspectionHome(t), Environ: nboot.Environ(os.Environ())}
	layout := store.CollectionLayout{Root: env.ToolDir("")}
	st, err := layout.Open(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	var first, last, key string
	for i, id := range []int{10, 20} {
		at := time.Date(2026, 1, 1, 0, i, 0, 0, time.UTC)
		d := swtele.New(device.Device{ID: "core", Name: "core", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "comware"}, at)
		for _, dim := range []evidence.Dimension{swtele.DimInterfaces, swtele.DimAggregates, swtele.DimConfig} {
			d.Observe(dim, evidence.StatusComplete)
			d.Collect(dim, at)
		}
		p := d.Interfaces.Ensure("GigabitEthernet1/0/1")
		p.Kind, p.Admin, p.Oper, p.Desc = swtele.KindPhysical, swtele.StateUp, swtele.StateUp, "PRIVATE runtime"
		allowed := set.New(set.Range[int]{Min: id, Max: id})
		p.Switching = &swtele.Switchport{Mode: swtele.ModeTrunk, PVID: swtele.Some(id), Allowed: &allowed}
		d.Config = &swtele.DeviceConfig{At: at, TimeBasis: "observed", Source: ledger.ConfigSourceSnapshot, Ports: map[string]*swtele.PortConfig{
			"GE1/0/1": {Desc: "PRIVATE intent", VRF: "PRIVATE", Addresses: []netip.Prefix{netip.MustParsePrefix("198.51.100.1/24")}, Mode: swtele.ModeTrunk, PVID: swtele.Some(id), Allowed: &allowed, Shutdown: swtele.Some(i == 1)},
		}}
		m, err := st.Save(t.Context(), at, "test", []*swtele.Device{d}, nil)
		if err != nil {
			t.Fatal(err)
		}
		first, last, key = last, m.Batch, swtele.ObservationKey(d.Identity)
	}
	return first, last, key
}

func TestIntentRegistry(t *testing.T) {
	first, last, key := configFixture(t)
	for _, ops := range [][]netop.Operation{operator.Operations(), operator.OperationsForEnvironment("", t.TempDir())} {
		reg, err := netop.NewRegistry(ops)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"intent", "drift", "device", "port", "ledger.diff", "device.detail"} {
			id := "swtele." + name
			args := map[string]any{"target": "192.0.2.1", "batch": last}
			switch name {
			case "intent", "drift":
				args["port"], args["device-key"] = "GE1/0/1", key
				if name == "intent" {
					args["compare"] = first
				}
			case "port":
				args = map[string]any{"batch": last, "port": "GE1/0/1"}
			case "ledger.diff":
				args = map[string]any{"from": first, "to": last, "kind": []string{"config_port"}}
			}
			var grants netop.Grants
			if name == "device.detail" {
				if _, err := reg.Call(t.Context(), id, args, nil); !errors.Is(err, netop.ErrDenied) {
					t.Fatalf("unprivileged read: %v", err)
				}
				grants = netop.Grants{"sensitive_read": true}
			}
			doc, err := reg.Call(t.Context(), id, args, grants)
			if err != nil || doc["status"] != "ok" {
				t.Fatalf("%s: %v %v", id, doc, err)
			}
			if err := reg.ValidateResult(id, doc); err != nil {
				t.Fatalf("%s: %v", id, err)
			}
			b, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			if name == "device.detail" {
				if !strings.Contains(string(b), "PRIVATE intent") {
					t.Fatal("sensitive details unavailable")
				}
				continue
			}
			for _, private := range []string{"PRIVATE", "198.51.100.", "192.0.2."} {
				if strings.Contains(string(b), private) {
					t.Fatalf("%s exposed a private field: %s", id, b)
				}
			}
			result, err := json.Marshal(doc["result"])
			if err != nil {
				t.Fatal(err)
			}
			switch name {
			case "intent":
				var r workflow.IntentReport
				if json.Unmarshal(result, &r) != nil || r.Current.DeviceKey != key || r.Current.Values.PVID != 20 || len(r.Changes) != 3 || r.Status != "compared" {
					t.Fatal(string(result))
				}
			case "drift":
				var r workflow.DriftReport
				if json.Unmarshal(result, &r) != nil || r.Status != "drifted" || r.Fields[3].State != swtele.ComparisonDrift {
					t.Fatal(string(result))
				}
			case "device":
				if !strings.Contains(string(result), key) || doc["result_version"] != 2 {
					t.Fatal(doc)
				}
			case "ledger.diff":
				if !strings.Contains(string(result), "config_port") {
					t.Fatal(doc)
				}
			}
		}
	}
}

func TestConfigArgumentBounds(t *testing.T) {
	t.Parallel()
	ops := operator.OperationsForEnvironment("lab", t.TempDir())
	for _, name := range []string{"intent", "drift"} {
		item := find(t, ops, name)
		grant, scope := item.ManagedAccess()
		if item.Effect != "read" || grant != "read" || scope != "environment" {
			t.Fatal(item.ID, grant, scope)
		}
		for _, args := range []map[string]any{
			{"target": "core"}, {"target": "core", "port": "GE1/0/1", "collect": true},
			{"target": "core", "port": "GE1/0/1", "environment": "other"},
			{"target": "core", "port": "GE1/0/1", "batch": "../bad"},
			{"target": "core", "port": "GE1/0/1", "device-key": "other"},
		} {
			doc, err := item.Invoke(t.Context(), args)
			if err != nil || doc["status"] != "invalid" {
				t.Fatalf("%s %v %v", name, doc, err)
			}
		}
	}
}

func TestConfigAlarmFollowUps(t *testing.T) {
	first, last, key := configFixture(t)
	reg, err := netop.NewRegistry(operator.OperationsForEnvironment("", t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	r := inspect(t, reg, "swtele.triage", map[string]any{"batch": last, "detail": true, "changes": true})
	if len(r.Actions) != 3 {
		t.Fatalf("config alarm needs a diagnosis, drift and intent, got %+v", r.Actions)
	}
	for _, a := range r.Actions {
		if a.Operation == "swtele.diagnose" {
			continue
		}
		if a.Arguments["batch"] != last || a.Arguments["device-key"] != key || a.Operation == "swtele.intent" && a.Arguments["compare"] != first {
			t.Fatalf("scope changed %+v", a)
		}
		doc, err := reg.Call(t.Context(), a.Operation, a.Arguments, nil)
		if err != nil || doc["status"] != "ok" {
			t.Fatalf("%s failed %v %v", a.Operation, err, doc)
		}
	}
}
