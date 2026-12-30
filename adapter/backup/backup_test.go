package backup_test

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store"
	source "github.com/gatework/netops/v2/store/backup"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/backup"
	"github.com/gatework/swtele/ledger"
)

func TestConfigForVerifiesReceiptAndIdentity(t *testing.T) {
	t.Parallel()
	ctx, root := t.Context(), t.TempDir()
	st, err := store.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	d := device.Device{ID: "leaf1", Name: "leaf", Platform: "h3c", Mgmt: netip.MustParseAddr("192.0.2.17"), Labels: map[string]string{"view": "blue"}}
	if err := source.Begin(ctx, st, []device.Device{d}); err != nil {
		t.Fatal(err)
	}
	const body = "sysname leaf\nreturn"
	at := time.Unix(1000, 0).UTC()
	row, err := source.Save(ctx, st, d, []byte(body), at, cache.SourceCollected)
	if err != nil {
		t.Fatal(err)
	}
	if err := source.Finish(ctx, st, []source.FileReceipt{row}); err != nil {
		t.Fatal(err)
	}
	dir, err := backup.OpenContext(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	b, basis, err := dir.ConfigFor(ctx, d)
	if err != nil || basis != "observation" || !b.At.Equal(at) || b.Device != swtele.ObservationKey(d) || b.Text != body || b.Source != ledger.ConfigSourceExternal {
		t.Fatalf("source lost: basis=%q at=%v err=%v", basis, b.At, err)
	}
	for _, edit := range []func(*device.Device){
		func(d *device.Device) { d.ID = "replacement" },
		func(d *device.Device) { d.Labels["view"] = "red" },
		func(d *device.Device) { d.Platform = "nxos" },
	} {
		other := d.Clone()
		edit(&other)
		b, _, err := dir.ConfigFor(ctx, other)
		if failure.Primary(err) != failure.CodeDrifted || b.Text != "" {
			t.Fatalf("accepted unrelated identity at the same IP: %v", err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, row.File), []byte("sysname fake\nreturn"), 0600); err != nil {
		t.Fatal(err)
	}
	if b, _, err := dir.ConfigFor(ctx, d); !errors.Is(err, source.ErrIntegrity) || b.Text != "" {
		t.Fatalf("substituted file accepted: %v", err)
	}
}
