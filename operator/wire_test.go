package operator

import (
	"testing"

	op "github.com/gatework/netops/operator"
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
