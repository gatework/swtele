package operator_test

import (
	"testing"

	"github.com/gatework/swtele/operator"
)

func TestListOperationsAdvertiseOffset(t *testing.T) {
	t.Parallel()
	ops := operator.OperationsForEnvironment("", t.TempDir())
	for _, id := range []string{"devices", "devices.live", "devices.collect", "ledger.list", "inventory.list", "network.scope.list", "topology.export", "ledger.diff"} {
		fields, _ := find(t, ops, id).InputSchema["properties"].(map[string]any)
		if fields["offset"] == nil || fields["limit"] == nil {
			t.Errorf("%s missing list page arguments: %v", id, fields)
		}
	}
	for _, id := range []string{"device", "path", "path.access", "network.scope.show"} {
		fields, _ := find(t, ops, id).InputSchema["properties"].(map[string]any)
		if fields["offset"] != nil {
			t.Errorf("%s should return a single document", id)
		}
	}
}
