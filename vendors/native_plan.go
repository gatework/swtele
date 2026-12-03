package vendors

import (
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/evidence"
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
func DependentReads(platform string) []DependentRead { return dependentReads[DriverPlatform(platform)] }

// CommandDimensions lists the dimensions assigned by this platform's decoder.
func CommandDimensions(platform, command string) []evidence.Dimension {
	return feeds(platformName(platform), command)
}

// RejectedOutput checks the body before a successful upstream sidecar can be reused.
func RejectedOutput(o capture.Output) bool { return clidoc.RejectedOutput(o) }
