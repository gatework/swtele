package workflow

import (
	"net/netip"

	"github.com/gatework/netops/device"
)

// MetricFilter selects the interface and device identity recorded at sampling.
type MetricFilter struct {
	Positional, Flags device.Selector
	Host              netip.Addr
	Port              string
}
