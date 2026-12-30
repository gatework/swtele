// Package backup supplies configuration text to the telemetry workflow.
package backup

import (
	"context"
	"net/netip"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/config"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/failure"
	source "github.com/gatework/netops/v2/store/backup"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
)

// Dir indexes available configurations by management address.
type Dir struct {
	index   *source.Directory
	records map[netip.Addr]*source.Record
}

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
	records := idx.Records()
	d := &Dir{index: idx, records: make(map[netip.Addr]*source.Record, len(records))}
	for i := range records {
		d.records[records[i].Host] = &records[i]
	}
	return d, nil
}

// Len returns the number of available backups.
func (d *Dir) Len() int { return d.index.Counts().Available }

// Config reads one bounded configuration body.
func (d *Dir) Config(ctx context.Context, host netip.Addr) (string, time.Time, bool, error) {
	return d.index.Read(ctx, host, 32<<20)
}

// ConfigFor rejects a different device or view before opening the private file.
// Read verifies the collector digest and returns the time of the actual bytes.
func (d *Dir) ConfigFor(ctx context.Context, id device.Device) (config.Backup, string, error) {
	if err := ctx.Err(); err != nil {
		return config.Backup{}, "", failure.Wrap(failure.Primary(err), "configuration", err)
	}
	r := d.records[id.Mgmt.Unmap()]
	if r == nil || r.Status == source.StatusMissing {
		return config.Backup{}, "", failure.New(failure.CodeIncomplete, "configuration")
	}
	if !r.Matches(id) || r.Status == source.StatusConflict {
		return config.Backup{}, "", failure.New(failure.CodeDrifted, "configuration")
	}
	if r.Status != source.StatusAvailable || r.Source == cache.SourceFallback || r.Source != "" && !r.Source.Available() {
		return config.Backup{}, "", failure.New(failure.CodeStorage, "configuration")
	}
	body, at, ok, err := d.Config(ctx, id.Mgmt)
	if err != nil {
		return config.Backup{}, "", err
	}
	if !ok {
		return config.Backup{}, "", failure.New(failure.CodeIncomplete, "configuration")
	}
	return config.Backup{Device: swtele.ObservationKey(id), Source: ledger.ConfigSourceExternal, Text: body, At: at.UTC()}, r.TimeBasis, nil
}
