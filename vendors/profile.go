package vendors

import (
	"maps"
	"slices"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
)

// HasProfile reports whether the platform has online collection commands.
func HasProfile(platform string) bool { return len(telemetryCommands[DriverPlatform(platform)]) > 0 }

// Profile returns all default commands, and optionally the extra probes.
func Profile(platform string, extra bool) []string {
	return CommandsFor(platform, nil, extra)
}

// CommandsFor returns the commands feeding any requested dimension.
func CommandsFor(platform string, dims []evidence.Dimension, extra bool) []string {
	return (RuntimeProfile{Extra: extra}).ProbeCommands(device.Device{Platform: platform}, dims)
}

// ProfileDimensions lists the dimensions fed by this collection profile.
func ProfileDimensions(platform string, extra bool) []evidence.Dimension {
	return (RuntimeProfile{Extra: extra}).Dimensions(platform)
}

// Platforms lists the platform keys with a profile in lexical order.
func Platforms() []string { return slices.Sorted(maps.Keys(aliases)) }
