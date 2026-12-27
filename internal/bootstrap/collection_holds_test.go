package bootstrap

import (
	"testing"

	"github.com/gatework/swtele/ledger"
)

func TestCollectionHoldsProtectImportedSources(t *testing.T) {
	t.Parallel()
	m := ledger.Manifest{Batch: "import", CollectionSources: []ledger.CollectionSource{
		{CollectionID: "external", DeviceKeys: map[string]string{"192.0.2.1": "verified-key"}},
		{CollectionID: "unverified"},
	}}
	got := collectionHolds(m, "swtele_ledger", m.Batch)
	if len(got) != 1 || got[0].CollectionID != "external" || got[0].Owner != m.Batch {
		t.Fatalf("import lost referenced evidence: %+v", got)
	}
	if len(collectionHolds(m, "swtele_pending", m.CollectionID)) != 0 {
		t.Fatal("import acquired anonymous pending holds")
	}
}
