package operator

import (
	"slices"
	"testing"

	op "github.com/gatework/netops/v2/operator"
)

func TestResultSchemaIsPrivateToEachDeclaration(t *testing.T) {
	t.Parallel()
	shape := func() map[string]any {
		t.Helper()
		item := op.Operation{ID: "swtele.assets.hardware"}
		declareResult(&item)
		props, _ := item.OutputSchema["properties"].(map[string]any)
		result, _ := props["result"].(map[string]any)
		choices, _ := result["anyOf"].([]any)
		if len(choices) == 0 {
			t.Fatal("missing result shape")
		}
		m, _ := choices[0].(map[string]any)
		if m == nil {
			t.Fatal("invalid result shape")
		}
		return m
	}
	first := shape()
	first["unexpected"] = true
	if _, ok := shape()["unexpected"]; ok {
		t.Fatal("a caller changed the shared result contract")
	}
}

func TestResultVersionsBoundForEveryOperation(t *testing.T) {
	t.Parallel()
	for _, items := range [][]op.Operation{Operations(), OperationsForEnvironment("lab", t.TempDir())} {
		for _, item := range items {
			props, _ := item.OutputSchema["properties"].(fields)
			id, _ := props["operation"].(fields)
			version, _ := props["result_version"].(fields)
			if id["const"] != item.ID || (version["const"] == nil && version["enum"] == nil) {
				t.Fatalf("%s missing fixed operation/version", item.ID)
			}
			switch item.ID {
			case "swtele.devices.live", "swtele.port.collect", "swtele.topology.export":
				if version["const"] != 2 {
					t.Errorf("%s missing list v2", item.ID)
				}
			case "swtele.risk", "swtele.flap", "swtele.assets.software.collect":
				if !slices.Equal(version["enum"].([]any), []any{1, 2}) {
					t.Errorf("%s missing detail versions", item.ID)
				}
			case "swtele.inventory.sync", "swtele.refresh", "swtele.members", "swtele.model":
				if version["const"] != 1 {
					t.Errorf("%s missing v1", item.ID)
				}
			}
		}
	}
}

func TestInvalidVersionMatchesSelectedVariant(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		id      string
		args    fields
		version int
	}{
		{"devices", nil, 2},
		{"assets.software.live", fields{"detail": true}, 1},
		{"assets.software.collect", nil, 2},
		{"risk", fields{"rule": []string{"health."}}, 1},
		{"health", fields{"detail": false}, 2},
	} {
		doc := invalid(tc.id, tc.args)
		if doc["result_version"] != tc.version || doc["operation"] != "swtele."+tc.id || doc["status"] != "invalid" {
			t.Errorf("%s invalid result version %v", tc.id, doc["result_version"])
		}
	}
}
