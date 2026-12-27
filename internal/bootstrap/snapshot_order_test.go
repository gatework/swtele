package bootstrap

import (
	"strings"
	"testing"

	"github.com/gatework/netops/v2/device"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
)

func TestRefreshVerifiesNumberedParentInput(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	ctx := t.Context()
	host := f.parent.Ledger.Devices()[0].Identity.Mgmt
	c, err := f.source.Load(ctx, host)
	if err != nil {
		t.Fatal(err)
	}
	port, ok := c.Answer("display interface brief")
	if !ok {
		t.Fatal("fixture has no interface data")
	}
	// An interface may be polled more than once in one session. The last
	// response owns its description throughout import and partial refresh.
	for len(c.Outputs) < 101 {
		c.Outputs = append(c.Outputs, port)
	}
	c.Outputs[100].Raw = strings.Replace(port.Raw, "pc", "final", 1)
	if err := f.c.raw.Save(ctx, c); err != nil {
		t.Fatal(err)
	}
	src, err := Source(f.c.raw.Root())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.app.Build(ctx, src, nil, device.Selector{}, ledger.Manifest{}); err != nil {
		t.Fatal(err)
	}
	v, err := f.app.Open(ctx, "", false)
	if err != nil {
		t.Fatal(err)
	}
	f.app.OpenSource = nil // exercise the cache as the only parent evidence
	for range 2 {
		d := v.Ledger.Device(host.String())
		if port := d.Interfaces.Get("GE1/0/1"); port == nil || port.Desc != "final" {
			t.Fatal("model lost the last interface response")
		}
		res, next, err := f.app.Refresh(ctx, v, workflow.RefreshRequest{
			Devices: []*swtele.Device{d}, Dims: []evidence.Dimension{swtele.DimCPU},
		})
		if err != nil || len(res.Refreshed) != 1 {
			t.Fatalf("cannot verify or refresh numbered input: %+v, %v", res, err)
		}
		v = next
	}
}
