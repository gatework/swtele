// Package backup supplies configuration text to the telemetry workflow.
package backup

import (
	"context"
	"net/netip"
	"time"

	source "github.com/gatework/netops/v2/store/backup"
)

// Dir indexes available configurations by management address.
type Dir struct{ index *source.Directory }

// Open indexes the manifest or flat backup directory.
func Open(dir string) (*Dir, error) {
	return OpenContext(context.Background(), dir)
}

// OpenContext indexes a directory and observes cancellation between entries.
func OpenContext(ctx context.Context, dir string) (*Dir, error) {
	idx, err := source.Open(ctx, dir)
	if err != nil {
		return nil, err
	}
	return &Dir{index: idx}, nil
}

// Len returns the number of available backups.
func (d *Dir) Len() int { return d.index.Counts().Available }

// Config reads one bounded configuration body.
func (d *Dir) Config(ctx context.Context, host netip.Addr) (string, time.Time, bool, error) {
	return d.index.Read(ctx, host, 32<<20)
}
