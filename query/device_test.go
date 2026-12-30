package query_test

import (
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/query"
)

func TestStaleConfig(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	fresh := now.Add(-24 * time.Hour)
	old := fresh.Add(-time.Second)
	for _, tc := range []struct {
		name           string
		backup, config time.Time
		stale          bool
	}{
		{name: "native without intent parser", backup: fresh},
		{name: "native overrides old intent", backup: fresh, config: old},
		{name: "old native", backup: old, stale: true},
		{name: "import", config: fresh},
		{name: "missing", stale: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d := &swtele.Device{Observed: now}
			if !tc.backup.IsZero() {
				d.Backup = &swtele.ConfigurationBackup{At: tc.backup}
				d.Observe(swtele.DimConfigBackup, evidence.StatusComplete)
			}
			if !tc.config.IsZero() {
				d.Config = &swtele.DeviceConfig{At: tc.config}
			}
			if got := query.StaleConfig(24 * time.Hour)(query.DeviceRow{Device: d}); got != tc.stale {
				t.Fatalf("stale %t, want %t", got, tc.stale)
			}
		})
	}
}

func TestUplinksAreDirectionalLogicalAttachments(t *testing.T) {
	t.Parallel()
	local, core, access, peer := routeDevice("192.0.2.1"), routeDevice("192.0.2.2"), routeDevice("192.0.2.3"), routeDevice("192.0.2.4")
	local.Identity.Role, core.Identity.Role, access.Identity.Role, peer.Identity.Role = "distribution", "core", "access", "distribution"
	for _, d := range []*swtele.Device{local, core, access, peer} {
		d.Identity.Name = d.Identity.Mgmt.String()
		d.Observe(swtele.DimNeighbors, evidence.StatusComplete)
		d.Collect(swtele.DimNeighbors, d.Observed)
	}
	for name, d := range map[string]*swtele.Device{"GE1/0/1": core, "GE1/0/2": core, "GE1/0/3": access, "GE1/0/4": peer} {
		p := local.Interfaces.Ensure(name)
		p.Kind = swtele.KindPhysical
		if d == core {
			p.Aggregate = "Po1"
		}
		d.Interfaces.Ensure(name).Kind = swtele.KindPhysical
		local.Neighbors = append(local.Neighbors, swtele.Neighbor{LocalPort: name, Protocol: "lldp", System: d.Name(), Port: name})
		d.Neighbors = append(d.Neighbors, swtele.Neighbor{LocalPort: name, Protocol: "lldp", System: local.Name(), Port: name})
	}
	ctx := routeContext(local, core, access, peer)
	rows := ctx.DeviceRows([]*swtele.Device{local, core})
	if rows[0].ConfirmedLinks != 4 || rows[0].UpstreamPeers != 1 || rows[0].UnknownDirection != 1 || !query.SingleUplink()(rows[0]) || rows[1].Uplinks != 0 {
		t.Fatal(rows)
	}
}
