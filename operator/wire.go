package operator

import (
	_ "embed"
	"encoding/json"
	"strings"
	"sync"

	op "github.com/gatework/netops/operator"
)

// The JSON contracts describe observable fields, including custom enum encoders,
// without exposing Go implementation types or private captures.
//
//go:embed results.json
var declarations []byte

var outputShapes = sync.OnceValue(func() map[string]map[string]any {
	var shapes map[string]map[string]any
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
	shape := outputShapes()[id]
	if shape == nil {
		panic("missing result contract for " + item.ID)
	}
	item.OutputSchema = op.WithResultSchema(shape)
}
