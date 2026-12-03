package bootstrap

import (
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/gatework/netops/store/environment"
)

func (r *Resources) database() string {
	if r.databaseRoot != "" {
		return r.databaseRoot
	}
	return r.Data
}

// A legacy archive remains readable until migration publishes its domain tables
// in the environment file. Fresh default environments write that file directly.
func (r *Resources) resolveDatabase(ctx context.Context) (string, error) {
	root := r.boot.DataRoot()
	if root == "" {
		return r.Data, nil
	}
	shared, err := environment.Path(root, r.boot.EnvironmentName(r.Environment))
	if err != nil {
		return "", err
	}
	_, legacyErr := os.Lstat(filepath.Join(r.Data, "swtele.db"))
	if legacyErr != nil && !errors.Is(legacyErr, fs.ErrNotExist) {
		return "", legacyErr
	}
	if errors.Is(legacyErr, fs.ErrNotExist) {
		return shared, nil
	}
	relative, err := filepath.Rel(root, filepath.Join(r.Data, "swtele.db"))
	if err != nil {
		return "", err
	}
	var adopted bool
	err = environment.Read(ctx, shared, func(db *sql.DB) error {
		var journal bool
		if err := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='migration_sources')").Scan(&journal); err != nil || !journal {
			return err
		}
		return db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM migration_sources WHERE path=?)", relative).Scan(&adopted)
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	if adopted {
		return shared, nil
	}
	return r.Data, nil
}
