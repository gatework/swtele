package workflow

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/gatework/netops/device"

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
			r.dev.L3.Forwarding = tables[r.host]
		}
	}
	return results, nil
}
