package cli

import (
	"bytes"
	"errors"
	"net/netip"
	"testing"
	"time"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/device"

	"github.com/gatework/swtele"
)

func TestLiveRejectsReassignedObservationBeforeDial(t *testing.T) {
	t.Parallel()
	old := device.Device{ID: "edge", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "h3c", Labels: map[string]string{"view": "blue"}}
	for _, tc := range []struct{ name, platform, view string }{
		{name: "view", platform: "h3c", view: "red"},
		{name: "platform", platform: "nxos", view: "blue"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			l := newRiskLedger(t)
			l.save(t, swtele.New(old, time.Now()))
			var out bytes.Buffer
			a := &app{env: Env{Home: l.home, Now: time.Now, Stdout: &out, Stderr: &out}}
			r, err := a.load(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			current := old.Clone()
			current.Platform, current.Labels["view"] = tc.platform, tc.view
			fleet := &queryFleet{ids: []device.Device{current}}
			r.Inventory, _ = device.New(fleet.ids)
			r.App.Inventory, r.App.Refresher = r.Inventory, fleet
			cmd := a.root()
			a.invocation = ncli.Configure(cmd)
			cmd.SetOut(&out)
			cmd.SetErr(&out)
			cmd.SetArgs([]string{"health", "--live", "--select", "id=edge"})
			if err := cmd.ExecuteContext(t.Context()); !errors.Is(err, ncli.ErrUsage) || len(fleet.dialed) != 0 {
				t.Fatalf("dialed %v, error %v: %s", fleet.dialed, err, &out)
			}
		})
	}
}
