package workflow_test

import (
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele/internal/workflow"
)

func TestRepeatedProcedureEvidence(t *testing.T) {
	t.Parallel()
	at := time.Unix(4000, 0).UTC()
	cr := cache.CommandReceipt{Command: "show fixture", Digest: evidence.DigestString("data"), Source: cache.SourceCollected, ObservedAt: at}
	dim := cache.DimensionReceipt{Dimension: "clients", Status: evidence.StatusComplete, Commands: []cache.CommandReceipt{cr, cr}}
	receipt := cache.Receipt{Dimensions: []cache.DimensionReceipt{dim}}
	if _, ok := workflow.EvaluateProducer(&receipt, []cache.CommandReceipt{cr}, at, at); ok {
		t.Fatal("one output vouched for two steps")
	}
	proofs := []cache.CommandReceipt{cr, cr}
	out, ok := workflow.EvaluateProducer(&receipt, proofs, at, at)
	if !ok || len(out.Steps) != 2 || len(out.Reusable) > 0 || out.Partial {
		t.Fatalf("two distinct observations unavailable: %+v", out)
	}
	for _, step := range out.Steps {
		if !step.Dimensions["clients"].Complete() {
			t.Fatal("lost step")
		}
	}
	if _, ok := workflow.EvaluateProducer(&receipt, proofs, at.Add(time.Second), at.Add(time.Minute)); ok {
		t.Fatal("expired observations reusable")
	}
	receipt.Dimensions[0].Commands = []cache.CommandReceipt{cr}
	receipt.Dimensions = append(receipt.Dimensions, cache.DimensionReceipt{Dimension: "another", Status: evidence.StatusComplete, Commands: []cache.CommandReceipt{cr}})
	shared, ok := workflow.EvaluateProducer(&receipt, proofs[:1], at, at)
	if !ok || len(shared.Reusable) != 1 || len(shared.Steps[0].Dimensions) != 2 {
		t.Fatalf("shared step lost: %+v", shared)
	}
}
