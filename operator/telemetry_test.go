package operator_test

import (
	"encoding/json"
	"errors"
	"maps"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/device"
	op "github.com/gatework/netops/v2/operator"

	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/operator"
)

func TestTelemetryRegistry(t *testing.T) {
	first, last, key := configFixture(t)
	for _, ops := range [][]op.Operation{operator.Operations(), operator.OperationsForEnvironment("", t.TempDir())} {
		reg, err := op.NewRegistry(ops)
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			id   string
			args map[string]any
		}{
			{"telemetry.catalog", map[string]any{}},
			{"telemetry.coverage", map[string]any{"batch": last, "limit": 1, "device-key": key}},
			{"telemetry.summary", map[string]any{"batch": last, "compare": first, "metric": "crc"}},
			{"situation", map[string]any{"batch": last, "compare": first}},
			{"situation", map[string]any{}},
		} {
			task := find(t, ops, tc.id)
			if task.Effect != "read" {
				t.Fatal(task.ID)
			}
			ctx := task.WithDeviceAuthorization(t.Context(), func(string, device.Device) bool { return true })
			if _, err := task.Invoke(ctx, tc.args); !errors.Is(err, op.ErrDenied) {
				t.Fatalf("scope %s: %v", task.ID, err)
			}
			doc, err := reg.Call(t.Context(), task.ID, tc.args, nil)
			if err != nil || doc["status"] != "ok" && doc["status"] != "partial" {
				t.Fatalf("%s: %v %v", tc.id, doc, err)
			}
			if err := reg.ValidateResult(task.ID, doc); err != nil {
				t.Fatalf("%s: %v", tc.id, err)
			}
			raw, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			for _, private := range []string{"PRIVATE", "192.0.2.", "198.51.100.", "\"mgmt\"", "\"target\"", "--batch"} {
				if strings.Contains(string(raw), private) {
					t.Fatalf("%s leaked %s", tc.id, private)
				}
			}
			if tc.id == "telemetry.coverage" {
				var result struct{ Result workflow.TelemetryCoverage }
				if err := json.Unmarshal(raw, &result); err != nil {
					t.Fatal(err)
				}
				page := result.Result
				if page.Total != 33 || len(page.Items) != 1 || page.Targets != 1 {
					t.Fatal(page)
				}
				args := maps.Clone(tc.args)
				args["cursor"], args["offset"] = page.Cursor, 1
				if _, err := reg.Call(t.Context(), task.ID, args, nil); err != nil {
					t.Fatal(err)
				}
				args["dimension"] = "config"
				stale, err := reg.Call(t.Context(), task.ID, args, nil)
				if err != nil || stale["status"] != "invalid" {
					t.Fatalf("cursor not bound to filter: %v %v", stale, err)
				}
			}
		}
	}
}

func TestTelemetryBoundAccess(t *testing.T) {
	ops := operator.OperationsForEnvironment("lab", t.TempDir())
	for _, id := range []string{"situation", "telemetry.catalog", "telemetry.coverage", "telemetry.summary"} {
		item := find(t, ops, id)
		if p, s := item.ManagedAccess(); p != "read" || s != "environment" {
			t.Fatalf("%s: %s %s", id, p, s)
		}
		invalid := []map[string]any{{"environment": "other"}, {"live": true}, {"collect": true}, {"offset": 1}, {"limit": 101}, {"site-key": "192.0.2.1"}}
		if id == "situation" {
			invalid = append(invalid, map[string]any{"batch": "2026-12-28_20-20-00"})
		}
		if id == "telemetry.summary" {
			invalid = append(invalid, map[string]any{}, map[string]any{"metric": "bogus"})
		}
		for _, args := range invalid {
			doc, err := item.Invoke(t.Context(), args)
			if err != nil || doc["status"] != "invalid" {
				t.Fatalf("%s accepted %v: %v %v", id, args, doc, err)
			}
		}
	}
}
