package operator

import (
	_ "embed"
	"encoding/json"
	"strings"
	"sync"

	op "github.com/gatework/netops/v2/operator"
)

// The JSON contracts describe observable fields, including custom enum encoders,
// without exposing Go implementation types or private captures.
//
//go:embed results.json
var declarations []byte

// Cache only the encoded contracts. Every operation owns its nested maps.
var outputShapes = sync.OnceValue(func() map[string]json.RawMessage {
	var shapes map[string]json.RawMessage
	if err := json.Unmarshal(declarations, &shapes); err != nil {
		panic(err)
	}
	return shapes
})

func declareResult(item *op.Operation) {
	if item.Effect == "operator_cli" {
		item.OutputSchema = op.HandoffSchema()
		return
	}
	id := strings.TrimPrefix(item.ID, "swtele.")
	for _, suffix := range []string{".live", ".collect", ".export"} {
		id = strings.TrimSuffix(id, suffix)
	}
	raw := outputShapes()[id]
	if raw == nil {
		panic("missing result contract for " + item.ID)
	}
	var shape map[string]any
	if err := json.Unmarshal(raw, &shape); err != nil {
		panic(err)
	}
	item.OutputSchema = op.WithResultSchema(shape)
}
