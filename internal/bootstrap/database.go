package bootstrap

import (
	"context"

	"github.com/gatework/netops/v2/store/environment"
)

func (r *Resources) database() string {
	if r.databaseRoot != "" {
		return r.databaseRoot
	}
	return r.Data
}

// Only the v2 environment database owns new publications. A leftover
// swtele.db must never redirect reads or writes into the old archive.
func (r *Resources) resolveDatabase(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	root := r.boot.DatabaseTarget(r.boot.EnvironmentName(r.Environment))
	if root == "" {
		root = r.Data
	}
	return environment.Path(root, r.boot.EnvironmentName(r.Environment))
}
