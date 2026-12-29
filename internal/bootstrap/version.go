package bootstrap

import (
	"context"

	"github.com/gatework/net-connector/profiles"
)

// VersionContext binds syntax rules without loading credentials or connecting.
func VersionContext(ctx context.Context) context.Context { return profiles.WithVersionDialects(ctx) }
