package operator

import (
	_ "embed"
	"encoding/json"
	"strings"
	"sync"

	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/swtele/internal/workflow"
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
	switch item.ID {
	case "swtele.device", "swtele.device.live", "swtele.device.collect":
		item.OutputSchema = op.ResultSchemaFor[[]deviceRead]()
		return
	case "swtele.intent":
		item.OutputSchema = op.ResultSchemaFor[workflow.IntentReport]()
		return
	case "swtele.drift":
		item.OutputSchema = op.ResultSchemaFor[workflow.DriftReport]()
		return
	case "swtele.measurement":
		item.OutputSchema = op.ResultSchemaFor[workflow.Measurement]()
		return
	case "swtele.dependencies":
		item.OutputSchema = op.ResultSchemaFor[workflow.DependencyReport]()
		return
	case "swtele.redundancy":
		item.OutputSchema = op.ResultSchemaFor[workflow.RedundancyReport]()
		return
	case "swtele.impact":
		item.OutputSchema = op.ResultSchemaFor[workflow.ExposureReport]()
		return
	case "swtele.situation":
		item.OutputSchema = op.ResultSchemaFor[workflow.SituationReport]()
		return
	case "swtele.telemetry.coverage":
		item.OutputSchema = op.ResultSchemaFor[workflow.TelemetryCoverage]()
		return
	case "swtele.telemetry.catalog":
		item.OutputSchema = op.ResultSchemaFor[workflow.TelemetryCatalog]()
		return
	case "swtele.telemetry.summary":
		item.OutputSchema = op.ResultSchemaFor[workflow.TelemetrySummary]()
		return
	case "swtele.triage":
		item.OutputSchema = op.ResultSchemaFor[workflow.DutyReport]()
		return
	case "swtele.diagnose":
		item.OutputSchema = op.ResultSchemaFor[diagnosticReport]()
		return
	}
	declareStoredResult(item)
}

func declareStoredResult(item *op.Operation) {
	id := strings.TrimPrefix(item.ID, "swtele.")
	for _, suffix := range []string{".live", ".collect", ".export"} {
		id = strings.TrimSuffix(id, suffix)
	}
	if id == "device.detail" {
		id = "device"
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
