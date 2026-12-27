package snapshot

import (
	"context"
	"fmt"
	"io/fs"
	"net/netip"

	"github.com/gatework/netops/v2/capture"
	nsnap "github.com/gatework/netops/v2/store/snapshot"
	"github.com/gatework/swtele/ledger"
)

// Cache reads live captures under the snapshot store's per-host lock.
type Cache struct{ store *nsnap.Store }

// Cached opens a source backed by a live snapshot store.
func Cached(store *nsnap.Store) *Cache { return &Cache{store: store} }

// Name returns the cache directory path.
func (c *Cache) Name() string { return c.store.Root() }

// Hosts lists device addresses with a stored capture.
func (c *Cache) Hosts(ctx context.Context) ([]netip.Addr, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("snapshot: list cached hosts: %w", err)
	}
	hosts, err := c.store.Hosts()
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return nil, fmt.Errorf("snapshot: list cached hosts: %w", err)
	}
	return hosts, nil
}

// Load reads the most recent fully written capture, recovering an interrupted save.
func (c *Cache) Load(ctx context.Context, host netip.Addr) (capture.Capture, error) {
	lock, err := c.store.Lock(ctx, host)
	if err != nil {
		return capture.Capture{}, fmt.Errorf("snapshot: %w", err)
	}
	defer lock.Close()
	input, ok, err := c.store.Load(ctx, host)
	if err != nil {
		return capture.Capture{}, fmt.Errorf("snapshot: %w", err)
	}
	if !ok {
		return capture.Capture{}, fmt.Errorf("snapshot: %s: %w: %w", host, ledger.ErrNoInput, fs.ErrNotExist)
	}
	return input, nil
}
