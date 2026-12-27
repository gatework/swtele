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
