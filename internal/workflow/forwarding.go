package workflow

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
)

type forwardingSource interface {
	Forwarding(ctx context.Context) (map[netip.Addr][]swtele.ForwardingTable, error)
}

func (a *App) decodeSnapshot(ctx context.Context, src Source, cfg Configs, hosts []netip.Addr, sel device.Selector) ([]decoded, error) {
	input, ok := src.(forwardingSource)
	if !ok {
		return a.decodeSelected(ctx, src, cfg, hosts, sel), nil
	}
	tables, err := input.Forwarding(ctx)
	if err != nil {
		return nil, fmt.Errorf("读取离线转发表：%w", err)
	}
	present := make(map[netip.Addr]bool, len(hosts))
	for _, h := range hosts {
		present[h] = true
	}
	for h := range tables {
		if !present[h] {
			return nil, fmt.Errorf("离线转发表的设备 %s 缺少对应快照目录", h)
		}
	}
	results := a.decodeSelected(ctx, src, cfg, hosts, sel)
	for _, r := range results {
		if r.err == nil && len(tables[r.host]) > 0 {
			replaceForwarding(r.dev, tables[r.host])
		}
	}
	return results, nil
}

// retainForwarding uses the new command replies for a routing refresh. Re-decoding
// the parent's raw inputs during an unrelated refresh must preserve the frozen
// tables, including any explicit forwarding.json overlay with its original time.
func retainForwarding(full, parent, current *swtele.Device, receipt *cache.Receipt) {
	retainRouteLookups(full, parent, current, receipt)
	const dim = swtele.DimForwarding
	if current.Coverage.Status(dim) != evidence.StatusNotRequested {
		if full != current {
			replaceForwarding(full, current.L3.Forwarding)
			full.Coverage = full.Coverage.With(dim, current.Coverage.Status(dim))
			full.Collect(dim, current.CollectedAt(dim))
		}
		return
	}
	if receipt != nil {
		for _, dr := range receipt.Dimensions {
			if dr.Dimension == dim && dr.Status != evidence.StatusUnsupported {
				full.L3.Forwarding = nil
				delete(full.Collected, dim)
				full.Coverage = full.Coverage.With(dim, evidence.StatusFailed)
				return
			}
		}
	}
	if parent == nil || !full.SameObservation(parent.Identity) {
		if full != current && full.Coverage.Status(dim) != evidence.StatusNotRequested {
			full.L3.Forwarding = nil
			delete(full.Collected, dim)
			full.Coverage = full.Coverage.With(dim, evidence.StatusNotRequested)
		}
		return
	}
	if len(parent.L3.Forwarding) != 0 || parent.Coverage.Status(dim) != evidence.StatusNotRequested {
		replaceForwarding(full, parent.L3.Forwarding)
		if status := parent.Coverage.Status(dim); status != evidence.StatusNotRequested {
			full.Coverage = full.Coverage.With(dim, status)
			full.Collect(dim, parent.CollectedAt(dim))
		}
	}
}

// The full table and an address-specific lookup have independent lifetimes.
// Start from the frozen parent, because a full collect need not replay its raw
// commands and a refresh's merged capture may contain superseded observations.
func retainRouteLookups(full, parent, current *swtele.Device, rc *cache.Receipt) {
	const dim = swtele.DimRouteLookups
	latest := swtele.Routing{}
	var requested evidence.Status
	var missingScope bool
	if rc != nil {
		for _, dr := range rc.Dimensions {
			if dr.Dimension == dim && dr.Status != evidence.StatusUnsupported {
				requested = dr.Status
				// If a command had no answer at all, its address cannot be
				// joined to a parsed observation. Keep only this round's scopes.
				missingScope = !dr.Status.Complete() && len(dr.Commands) > len(current.L3.Lookups)
				break
			}
		}
	}
	sameParent := parent != nil && full.SameObservation(parent.Identity)
	if sameParent && !missingScope && (requested == "" || len(current.L3.Lookups) > 0) {
		for _, o := range parent.L3.Lookups {
			latest.RecordLookup(o)
		}
	}
	for _, o := range current.L3.Lookups {
		latest.RecordLookup(o)
	}
	if len(latest.Lookups) == 0 {
		status := current.Coverage.Status(dim)
		switch {
		case requested != "" && status == evidence.StatusNotRequested:
			status = evidence.StatusFailed
		case sameParent && requested == "" && status == evidence.StatusNotRequested:
			status = parent.Coverage.Status(dim)
		}
		if len(full.L3.Lookups) > 0 || status != evidence.StatusNotRequested || full.Coverage.Status(dim) != evidence.StatusNotRequested {
			full.L3.Lookups = nil
			delete(full.Collected, dim)
			full.Coverage = full.Coverage.With(dim, status)
		}
		return
	}
	full.L3.Lookups = latest.Lookups
	full.UpdateLookupCoverage()
	if missingScope {
		full.Coverage = full.Coverage.With(dim, evidence.Worse(full.Coverage.Status(dim), requested))
	}
}

func replaceForwarding(d *swtele.Device, tables []swtele.ForwardingTable) {
	const dim = swtele.DimForwarding
	d.L3.Forwarding = tables
	delete(d.Collected, dim)
	if len(tables) == 0 {
		return
	}
	status := evidence.StatusComplete
	for _, table := range tables {
		status = evidence.Worse(status, table.Coverage)
		d.Collect(dim, table.ObservedAt)
	}
	d.Coverage = d.Coverage.With(dim, status)
}

// A shell-successful reply may still describe an incomplete routing table or
// an incomplete protocol neighbor list. Preserve that distinction in the manifest.
func incompleteRouting(d *swtele.Device) bool {
	if d == nil {
		return false
	}
	for _, dim := range []evidence.Dimension{swtele.DimForwarding, swtele.DimRouteLookups, swtele.DimOSPF, swtele.DimBGP} {
		status := d.Coverage.Status(dim)
		if status == evidence.StatusPartial || status == evidence.StatusFailed {
			return true
		}
	}
	return false
}
