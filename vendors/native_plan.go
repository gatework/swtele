package vendors

import (
	"slices"
	"strconv"
	"strings"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele/vendors/internal/clidoc"
)

//go:generate go -C ../../net-connector run $PWD/gendependent.go -out $PWD/dependent_generated.go

// DependentRead is one vendor read gated by device configuration or discovered instances.
type DependentRead struct {
	ExceptModels []string
	AfterRuntime bool
	Command      string
	Feature      string
}

// DependentReads supplies the platform's native conditional read catalog.
func DependentReads(platform string) []DependentRead {
	reads := slices.Clone(dependentReads[DriverPlatform(platform)])
	for i := range reads {
		reads[i].ExceptModels = slices.Clone(reads[i].ExceptModels)
	}
	return reads
}

// CommandDimensions lists the dimensions assigned by this platform's decoder.
func CommandDimensions(platform, command string) []evidence.Dimension {
	return feeds(platformName(platform), command)
}

// ReplayCommand checks the full recorded command for an attested dimension.
// The decoder catalog contains prefix entries for parameterized commands.
// A bare prefix, unknown suffix or point lookup is not a table read.
func ReplayCommand(platform, command string, dim evidence.Dimension) bool {
	name := platformName(platform)
	if !slices.Contains(feeds(name, command), dim) {
		return false
	}
	if name == Hillstone {
		if n, ok := strings.CutPrefix(command, "show lacp aggregate"); ok {
			v, err := strconv.ParseUint(n, 10, 32)
			return err == nil && v > 0 && n == strconv.FormatUint(v, 10)
		}
	}
	for _, read := range dependentReads[DriverPlatform(platform)] {
		if prefix, ok := strings.CutSuffix(read.Command, "{vrf}"); ok {
			if token, matched := strings.CutPrefix(command, prefix); matched {
				return instanceToken.MatchString(token)
			}
		}
	}
	return slices.Contains(Commands(name), command)
}

// RejectedOutput checks the body before a successful upstream sidecar can be reused.
func RejectedOutput(o capture.Output) bool { return clidoc.RejectedOutput(o) }
