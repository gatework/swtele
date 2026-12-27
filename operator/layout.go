package operator

import (
	"github.com/gatework/netops/v2/bootstrap"
	local "github.com/gatework/swtele/internal/bootstrap"
)

// LayoutSpec declares the module's storage and offline configuration check.
func LayoutSpec() bootstrap.ModuleSpec {
	return bootstrap.ModuleSpec{
		Name:     "swtele",
		Purposes: []bootstrap.Purpose{bootstrap.Cache, bootstrap.Collections, bootstrap.Configurations, bootstrap.Observations, bootstrap.Jobs, bootstrap.Events, bootstrap.Recordings},
		Validate: local.ValidateDocument,
	}
}
