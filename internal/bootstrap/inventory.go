package bootstrap

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"time"

	ncv "github.com/gatework/net-connector/vendors"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/inventory"
	"github.com/gatework/netops/v2/secret"
	store "github.com/gatework/swtele/adapter/catalog"
	"github.com/gatework/swtele/adapter/sqlite"
)

// InventoryDevice includes effective identity and enrollment sources.
type InventoryDevice = store.DeviceEntry

func (r *Resources) effectiveInventory(ctx context.Context, path string) (*device.Inventory, error) {
	var yaml []device.Device
	if r.Config.Inventory != "" {
		inv, err := inventory.ReadFile(ctx, path)
		if err != nil {
			return nil, err
		}
		yaml = inv.All()
		r.yamlDevices, r.inventoryPath = yaml, path
	}
	var rows []InventoryDevice
	err := r.readInventory(ctx, func(st *store.Store) error {
		var err error
		rows, err = st.Preview(ctx, yaml, false)
		if err == nil && r.App != nil {
			r.App.ManagedAddresses, err = st.KnownAddresses(ctx)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	ds := make([]device.Device, 0, len(rows))
	for _, row := range rows {
		ds = append(ds, row.Device)
	}
	inv, _ := device.New(ds)
	return inv, nil
}

func (r *Resources) catalogInventory(ctx context.Context, yaml []device.Device, disabled bool) ([]InventoryDevice, error) {
	var rows []InventoryDevice
	err := r.readInventory(ctx, func(st *store.Store) error {
		var err error
		rows, err = st.Preview(ctx, yaml, disabled)
		return err
	})
	return rows, err
}

// readInventory uses the YAML view even before a database has been created.
func (r *Resources) readInventory(ctx context.Context, read func(*store.Store) error) error {
	opened := false
	err := sqlite.Read(ctx, r.database(), func(db *sql.DB) error {
		s, err := store.Open(ctx, db, false)
		if err != nil {
			return err
		}
		opened = true
		return read(s)
	})
	if err != nil || opened {
		return err
	}
	return read(&store.Store{})
}

// InventoryDetail shows the effective identity and its current sources without syncing them.
func (r *Resources) InventoryDetail(ctx context.Context, addr netip.Addr) (store.DeviceDetail, error) {
	var detail store.DeviceDetail
	err := r.readInventory(ctx, func(s *store.Store) error {
		var err error
		detail, err = s.DeviceDetail(ctx, addr, r.yamlDevices)
		return err
	})
	return detail, err
}

// InventoryRows uses shared YAML for environment members, including their stable cache identities.
func (r *Resources) InventoryRows(ctx context.Context, disabled bool) ([]InventoryDevice, error) {
	return r.catalogInventory(ctx, r.yamlDevices, disabled)
}

func (r *Resources) openInventoryWriter(ctx context.Context) (*store.Store, *sql.DB, error) {
	db, err := sqlite.OpenWriter(ctx, r.database())
	if err != nil {
		return nil, nil, err
	}
	st, err := store.Open(ctx, db, true)
	if err == nil && r.inventoryPath != "" {
		err = st.RefreshYAML(ctx, func(ctx context.Context) ([]device.Device, error) {
			inv, err := inventory.ReadFile(ctx, r.inventoryPath)
			if err != nil {
				return nil, err
			}
			return inv.All(), nil
		})
	}
	if err != nil {
		_ = db.Close()
		return nil, nil, err
	}
	return st, db, nil
}

// EditDevice changes local enrollment in this environment.
func (r *Resources) EditDevice(ctx context.Context, action string, addr netip.Addr, fields []string, patch func(*device.Device), inherit ...string) error {
	st, db, err := r.openInventoryWriter(ctx)
	if err != nil {
		return err
	}
	defer db.Close()
	return st.EditDevice(ctx, action, addr, fields, patch, inherit...)
}

// SyncInventory imports a complete, fresh Netdisco inventory into this environment.
func (r *Resources) SyncInventory(ctx context.Context) (store.SyncResult, error) {
	var out store.SyncResult
	if r.Config.Netdisco == nil {
		return out, fmt.Errorf("%w: inventory sync 需要 Netdisco 清单设置", nboot.ErrConfig)
	}
	cfg := *r.Config.Netdisco
	if cfg.Source != "" && cfg.Source != inventory.NetdiscoHTTP {
		return out, fmt.Errorf("%w: netdisco.source 需要 http", nboot.ErrConfig)
	}
	effective, err := r.credentials()
	if err != nil {
		return out, err
	}
	cfg.URL = cmp.Or(cfg.URL, effective["ND_URL"])
	cfg.CacheDirectory, cfg.CacheMode = "", "refresh"
	src := inventory.Netdisco{Config: cfg, Classifier: ncv.Builtin(), Credentials: inventory.NetdiscoCredentials{Username: effective["ND_USERNAME"], Password: secret.New(effective["ND_PASSWORD"]), APIKey: secret.New(effective["ND_API_KEY"])}}
	at := time.Now()
	ds, report, err := src.Devices(ctx)
	if err != nil {
		return out, fmt.Errorf("bootstrap: sync Netdisco: %w", err)
	}
	if report.Stale || report.Dropped[inventory.DropInvalidAddress] > 0 {
		return out, errors.New("同步失败，Netdisco 清单过期或含无效地址")
	}
	st, db, err := r.openInventoryWriter(ctx)
	if err != nil {
		return out, err
	}
	defer db.Close()
	return st.Sync(ctx, "netdisco", ds, at)
}

// CacheMembers resolves environment membership without opening policy files, ledgers or credentials.
func CacheMembers(ctx context.Context, env nboot.Env, opts Settings) (*nboot.Environment, *device.Inventory, error) {
	env.App = App
	document, err := opts.readSettings(ctx, env)
	if err != nil {
		return nil, nil, err
	}
	cfg, profile, err := resolveSettings(ctx, env, opts, document)
	if err != nil || profile == nil {
		return profile, nil, err
	}
	r := Resources{boot: env, settings: opts, Config: cfg, Environment: profile, Data: dataDirectory(env, cfg, profile, filepath.Dir(document.Path))}
	r.databaseRoot, err = r.resolveDatabase(ctx)
	if err != nil {
		return profile, nil, err
	}
	inv, err := r.effectiveInventory(ctx, profile.Inventory)
	return profile, inv, err
}

// PrepareWatch refreshes the effective inventory before freezing one scheduled collection.
func (r *Resources) PrepareWatch(ctx context.Context, now time.Time) (syncErr, loadErr error) {
	if r.credentials != nil {
		r.credentials = r.roundCredentials(ctx)
	}
	return r.PrepareInventory(ctx, now, false)
}

// PrepareInventory updates Netdisco and freezes the effective device inventory for a run.
func (r *Resources) PrepareInventory(ctx context.Context, now time.Time, force bool) (syncErr, loadErr error) {
	if r.syncsInventory() {
		var last time.Time
		syncErr = r.readInventory(ctx, func(st *store.Store) error {
			var err error
			last, err = st.LastSync(ctx, "netdisco")
			return err
		})
		if syncErr == nil && (force || last.IsZero() || now.Sub(last) >= cmp.Or(r.Config.InventorySyncInterval, 24*time.Hour)) {
			_, syncErr = r.SyncInventory(ctx)
		}
	}
	if err := ctx.Err(); err != nil {
		return syncErr, err
	}
	if r.inventoryPath == "" && r.Config.Netdisco == nil && r.runtime == nil && r.App.Collector != nil {
		return syncErr, nil
	}
	return syncErr, wireInventory(ctx, r, r.inventoryPath, r.credentials, false, false)
}

// syncsInventory reports whether this run may refresh its Netdisco source.
func (r *Resources) syncsInventory() bool {
	return r.Config.Netdisco != nil && !r.settings.ExistingInventory
}
