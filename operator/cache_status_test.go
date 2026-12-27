package operator_test

import (
	"testing"

	netop "github.com/gatework/netops/v2/operator"
	"github.com/gatework/swtele/operator"
)

func TestCacheStatusSchemaDistinguishesLedgerAdmission(t *testing.T) {
	t.Parallel()
	task := find(t, operator.OperationsForEnvironment("lab", t.TempDir()), "cache.status")
	registry, err := netop.NewRegistry([]netop.Operation{task})
	if err != nil {
		t.Fatal(err)
	}
	type object = map[string]any
	receipt := object{"stored": false, "batch_stored": true, "snapshot": []object{{"command": "display version", "outcome": "superseded"}}}
	for _, tc := range []struct {
		name   string
		result object
		valid  bool
	}{
		{"snapshot", object{"environment": "lab", "devices": []object{{"device": "edge", "answers": 1, "attempt": object{"receipt": receipt}}}}, true},
		{"ledger", object{"batch": "b", "devices": []object{{"device": object{"id": "edge"}, "ledger_admitted": true, "receipt": receipt}}}, true},
		{"empty collection", object{"devices": []object{}}, true},
		{"snapshot missing environment", object{"devices": []object{{"device": "edge", "answers": 1}}}, false},
		{"missing ledger admission", object{"batch": "b", "devices": []object{{"device": object{}, "receipt": receipt}}}, false},
		{"invalid snapshot flag", object{"batch": "b", "devices": []object{{"device": object{}, "ledger_admitted": true, "receipt": object{"stored": "yes", "batch_stored": false}}}}, false},
	} {
		doc := object{"schema": "gatework.operation.v2", "operation": task.ID, "request_id": "r", "result_version": 1, "status": "ok", "result": tc.result, "issues": []any{}, "evidence": []any{}, "next_actions": []any{}}
		if err := registry.ValidateResult(task.ID, doc); (err == nil) != tc.valid {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}
