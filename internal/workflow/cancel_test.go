package workflow

import (
	"context"
	"errors"
	"net/netip"
	"runtime"
	"testing"

	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
)

type cancelingSource struct {
	cancel context.CancelFunc
	loads  int
}

func (*cancelingSource) Name() string { return "canceling source" }

func (*cancelingSource) Hosts(context.Context) ([]netip.Addr, error) {
	hosts := make([]netip.Addr, 128)
	for i := range hosts {
		hosts[i] = netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)})
	}
	return hosts, nil
}

func (s *cancelingSource) Load(ctx context.Context, _ netip.Addr) (capture.Capture, error) {
	s.loads++
	s.cancel()
	return capture.Capture{}, ctx.Err()
}

func TestReadSnapshotStopsSchedulingOnCancellation(t *testing.T) {
	previous := runtime.GOMAXPROCS(1)
	t.Cleanup(func() { runtime.GOMAXPROCS(previous) })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	src := &cancelingSource{cancel: cancel}
	_, err := (&App{}).ReadSnapshot(ctx, src, device.Selector{})
	if !errors.Is(err, context.Canceled) || src.loads != 1 {
		t.Fatalf("started %d loads: %v", src.loads, err)
	}
}
