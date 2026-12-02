package bootstrap

import (
	"context"
	"net/netip"
	"path/filepath"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/store/snapshot"
)

// Attempts reads the selected current inventory's latest attempts. Historical batches never call it.
func (r *Resources) Attempts(ctx context.Context, sel device.Selector) (map[netip.Addr]cache.Status, error) {
	rows := map[netip.Addr]cache.Status{}
	if r.Environment != nil && r.Inventory != nil {
		fleet := snapshot.NewFleet(r.Environment.CacheDir, r.Inventory)
		for _, id := range r.Inventory.Select(sel) {
			if !SupportsTelemetry(id) {
				continue
			}
			st, _, err := fleet.Status(ctx, id.Mgmt)
			if err != nil {
				return nil, err
			}
			rows[id.Mgmt] = st
		}
		return rows, nil
	}
	if r.Inventory != nil {
		for _, id := range r.Inventory.Select(sel) {
			if SupportsTelemetry(id) {
				rows[id.Mgmt] = cache.Status{}
			}
		}
	}
	// Standalone collectors write runtime. Older stores kept the receipt beside the raw input.
	for _, area := range []string{"runtime", "raw"} {
		root := filepath.Join(r.Data, area)
		if err := r.readAttempts(ctx, root, sel, rows); err != nil {
			return nil, err
		}
	}
	return rows, nil
}

func (r *Resources) readAttempts(ctx context.Context, root string, sel device.Selector, rows map[netip.Addr]cache.Status) error {
	hosts, err := snapshot.ListStatusHosts(root)
	if err != nil {
		return err
	}
	for _, h := range hosts {
		if !sel.MayMatchAddress(h) {
			continue
		}
		st, ok, err := snapshot.ReadStatus(ctx, root, h)
		if err != nil {
			return err
		}
		if ok && (rows[h].LastAttempt.IsZero() || st.LastAttempt.After(rows[h].LastAttempt)) {
			if r.Inventory != nil && r.Inventory.Len() > 0 {
				id, found := r.Inventory.ByAddr(h)
				if !found || !sel.Match(id) || st.Receipt != nil && st.Receipt.DeviceKey() != cache.DeviceKey(id, id.Labels["view"]) {
					continue
				}
			}
			rows[h] = st
		}
	}
	return nil
}
