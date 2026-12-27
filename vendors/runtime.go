package vendors

import (
	"slices"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
)

// RuntimeProfile is the probe plan for one environment query. Cached optional
// routing probes may satisfy an offline read. Extra
// routes for another address family do not determine completeness of this one.
type RuntimeProfile struct {
	Extra       bool
	Stored      bool
	RouteFamily string
}

//go:generate go -C ../../net-connector run $PWD/genrouting.go -out $PWD/routing_commands_generated.go -telemetry $PWD/telemetry_commands_generated.go

// routingProbe is the subset of the driver declaration used for query planning.
type routingProbe struct {
	command  string
	kind     string
	family   string
	optional bool
}

// ProbeCommands returns exactly the commands required for these dimensions.
func (p RuntimeProfile) ProbeCommands(d device.Device, dims []evidence.Dimension) []string {
	driver := DriverPlatform(d.Platform)
	name := decoders[driver]
	if name == "" {
		return nil
	}
	var out []string
	add := func(command string) {
		if len(dims) == 0 || slices.ContainsFunc(feeds(name, command), func(dim evidence.Dimension) bool {
			return slices.Contains(dims, dim)
		}) {
			if !slices.Contains(out, command) {
				out = append(out, command)
			}
		}
	}
	for _, command := range telemetryCommands[driver] {
		add(command)
	}
	probes := routingProbes[driver]
	for _, probe := range probes {
		if p.includes(probe, probes) {
			add(probe.command)
		}
	}
	return out
}

// Dimensions returns the evidence available from this plan on the platform.
func (p RuntimeProfile) Dimensions(platform string) []evidence.Dimension {
	name := platformName(platform)
	var out []evidence.Dimension
	for _, cmd := range p.ProbeCommands(device.Device{Platform: platform}, nil) {
		out = append(out, feeds(name, cmd)...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (p RuntimeProfile) includes(probe routingProbe, available []routingProbe) bool {
	if probe.kind != "table" {
		// A cached optional command can supply an otherwise unavailable protocol.
		// A second, optional address family does not invalidate its default read.
		return !probe.optional || p.Extra || p.Stored && !slices.ContainsFunc(available, func(other routingProbe) bool {
			return other.kind == probe.kind && !other.optional
		})
	}
	if p.RouteFamily != "" && probe.family != "" && p.RouteFamily != probe.family {
		return false
	}
	return !probe.optional || p.Extra || p.Stored && probe.family == "ipv6" && p.RouteFamily == probe.family
}
