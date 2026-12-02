package catalog

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"time"

	"github.com/gatework/netops/device"
	domain "github.com/gatework/swtele/catalog"
)

// DeviceEntry identifies a device and the inventory sources contributing to it.
type DeviceEntry struct {
	device.Device
	Sources  []string `json:"sources"`
	Disabled bool     `json:"disabled,omitempty"`
}

type record struct {
	device.Device
	source  string
	removed bool
	fields  []string
}

func inventoryRows(ctx context.Context, q querier, address string) ([]record, error) {
	query := `SELECT source,mgmt,id,name,platform,vendor,model,version,role,site,labels,overrides,removed
		FROM inventory_source_devices`
	var args []any
	if address != "" {
		query += " WHERE mgmt=?"
		args = append(args, address)
	}
	query += ` ORDER BY CASE source WHEN 'netdisco' THEN 1 WHEN 'yaml' THEN 2 ELSE 3 END,mgmt`
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("catalog: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []record
	for rows.Next() {
		var d record
		var mgmt, labels, fields string
		if err := rows.Scan(&d.source, &mgmt, &d.ID, &d.Name, &d.Platform, &d.Vendor, &d.Model, &d.Version, &d.Role, &d.Site, &labels, &fields, &d.removed); err != nil {
			return nil, fmt.Errorf("catalog: %w", err)
		}
		if d.Mgmt, err = netip.ParseAddr(mgmt); err != nil {
			return nil, fmt.Errorf("catalog: %w", err)
		}
		if err = json.Unmarshal([]byte(labels), &d.Labels); err != nil {
			return nil, fmt.Errorf("catalog: %w", err)
		}
		if err = json.Unmarshal([]byte(fields), &d.fields); err != nil {
			return nil, fmt.Errorf("catalog: %w", err)
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("catalog: read device rows: %w", err)
	}
	return out, nil
}

func merge(base *device.Device, r record) {
	base.Mgmt = r.Mgmt
	domain.MergeDeviceFields(base, &r.Device, r.fields)
	if slices.Contains(r.fields, "labels") {
		base.Labels = maps.Clone(r.Labels)
	} else if len(r.Labels) > 0 {
		if base.Labels == nil {
			base.Labels = map[string]string{}
		}
		maps.Copy(base.Labels, r.Labels)
	}
}

func effective(rows []record, includeDisabled bool) ([]DeviceEntry, error) {
	entries := map[netip.Addr]DeviceEntry{}
	for _, r := range rows {
		d := entries[r.Mgmt]
		d.Disabled = r.removed
		merge(&d.Device, r)
		d.Sources = append(d.Sources, r.source)
		entries[r.Mgmt] = d
	}
	out := make([]DeviceEntry, 0, len(entries))
	ids := map[string]netip.Addr{}
	for _, addr := range slices.SortedFunc(maps.Keys(entries), netip.Addr.Compare) {
		row := entries[addr]
		row.Device = row.Normalize()
		if row.Disabled {
			if includeDisabled {
				out = append(out, row)
			}
			continue
		}
		if other, exists := ids[row.ID]; exists {
			return nil, fmt.Errorf("设备 ID %q 同时对应 %s 和 %s", row.ID, other, addr)
		}
		if err := row.Validate(); err != nil {
			return nil, err
		}
		ids[row.ID] = addr
		out = append(out, row)
	}
	return out, nil
}

// Devices returns the effective inventory, optionally including operator-disabled devices.
func (s *Store) Devices(ctx context.Context, includeDisabled bool) ([]DeviceEntry, error) {
	rows, err := inventoryRows(ctx, s.db, "")
	if err != nil {
		return nil, err
	}
	return effective(rows, includeDisabled)
}

// DeviceDetail includes the fields an operator explicitly set, even when empty.
type DeviceDetail struct {
	DeviceEntry
	ManualFields []string                 `json:"manual_fields"`
	SourceValues map[string]device.Device `json:"source_values"`
}

// DeviceDetail reads one effective identity, including its disable and override state.
func (s *Store) DeviceDetail(ctx context.Context, addr netip.Addr, yaml []device.Device) (DeviceDetail, error) {
	if !addr.IsValid() {
		return DeviceDetail{}, errors.New("设备管理地址无效")
	}
	rows, err := s.previewRows(ctx, yaml, addr.Unmap())
	if err != nil {
		return DeviceDetail{}, err
	}
	entries, err := effective(rows, true)
	if err != nil {
		return DeviceDetail{}, err
	}
	if len(entries) == 0 {
		return DeviceDetail{}, fmt.Errorf("清单中没有设备 %s", addr)
	}
	detail := DeviceDetail{DeviceEntry: entries[0], ManualFields: []string{}, SourceValues: make(map[string]device.Device, len(rows))}
	for _, r := range rows {
		detail.SourceValues[r.source] = r.Device
		if r.source == "manual" || r.source == "override" {
			detail.ManualFields = append(detail.ManualFields, r.fields...)
		}
	}
	return detail, nil
}

func putDevice(ctx context.Context, tx *sql.Tx, r record) error {
	labels, err := json.Marshal(r.Labels)
	if err != nil {
		return fmt.Errorf("catalog: %w", err)
	}
	fields, err := json.Marshal(r.fields)
	if err != nil {
		return fmt.Errorf("catalog: %w", err)
	}
	_, err = tx.ExecContext(ctx, `INSERT OR REPLACE INTO inventory_source_devices
		(source,mgmt,id,name,platform,vendor,model,version,role,site,labels,overrides,removed)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`, r.source, r.Mgmt.String(), r.ID, r.Name, r.Platform, r.Vendor, r.Model, r.Version, r.Role, r.Site, string(labels), string(fields), r.removed)
	if err != nil {
		return fmt.Errorf("catalog: %w", err)
	}
	return nil
}

// SyncResult counts changes in one authoritative source, before manual overrides.
type SyncResult struct {
	Added      int  `json:"added"`
	Updated    int  `json:"updated"`
	Removed    int  `json:"removed"`
	Unchanged  int  `json:"unchanged"`
	Superseded bool `json:"superseded,omitempty"`
}

// Sync replaces one complete source snapshot. The counts describe committed changes.
func (s *Store) Sync(ctx context.Context, source string, devices []device.Device, started time.Time) (SyncResult, error) {
	var stats SyncResult
	if source != "yaml" && source != "netdisco" {
		return stats, fmt.Errorf("未知清单来源 %q", source)
	}
	digest, err := sourceDigest(devices)
	if err != nil {
		return stats, err
	}
	err = s.write(ctx, func(tx *sql.Tx) error {
		var err error
		stats, err = syncSource(ctx, tx, source, devices, started, digest)
		return err
	})
	if err != nil {
		return SyncResult{}, err
	}
	return stats, nil
}

func sourceDigest(devices []device.Device) (string, error) {
	_, report := device.New(devices)
	if len(report.Rejected) > 0 {
		return "", fmt.Errorf("清单第 %d 项无效: %s", report.Rejected[0].Index+1, report.Rejected[0].Reason)
	}
	encoded, err := json.Marshal(devices)
	if err != nil {
		return "", fmt.Errorf("catalog: encode sync revision: %w", err)
	}
	return fmt.Sprintf("%x", sha256.Sum256(encoded)), nil
}

// RefreshYAML reuses an unchanged local file without acquiring SQLite's writer.
// If it changed, reread under the write lock so a delayed reader cannot publish
// file contents that have since been replaced.
func (s *Store) RefreshYAML(ctx context.Context, read func(context.Context) ([]device.Device, error)) error {
	devices, err := read(ctx)
	if err != nil {
		return err
	}
	digest, err := sourceDigest(devices)
	if err != nil {
		return err
	}
	var unchanged bool
	if err := s.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM catalog_sources WHERE source='yaml' AND digest=?)", digest).Scan(&unchanged); err != nil {
		return fmt.Errorf("catalog: read YAML revision: %w", err)
	}
	if unchanged {
		return nil
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		current, err := read(ctx)
		if err != nil {
			return err
		}
		digest, err := sourceDigest(current)
		if err != nil {
			return err
		}
		_, err = syncSource(ctx, tx, "yaml", current, time.Now(), digest)
		return err
	})
}

func syncSource(ctx context.Context, tx *sql.Tx, source string, devices []device.Device, started time.Time, digest string) (SyncResult, error) {
	var old string
	var prev int64
	err := tx.QueryRowContext(ctx, "SELECT synced_ns,digest FROM catalog_sources WHERE source=?", source).Scan(&prev, &old)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return SyncResult{}, fmt.Errorf("catalog: source revision: %w", err)
	}
	if err == nil && (started.UnixNano() < prev || started.UnixNano() == prev && old != digest) {
		return SyncResult{Superseded: true}, nil
	}
	if _, err = tx.ExecContext(ctx, "INSERT OR REPLACE INTO catalog_sources(source,synced_ns,digest) VALUES(?,?,?)", source, started.UnixNano(), digest); err != nil {
		return SyncResult{}, fmt.Errorf("catalog: save source revision: %w", err)
	}
	if old == digest {
		return SyncResult{Unchanged: len(devices)}, nil
	}
	return replaceSource(ctx, tx, source, devices)
}

func replaceSource(ctx context.Context, tx *sql.Tx, source string, devices []device.Device) (SyncResult, error) {
	var stats SyncResult
	rows, err := inventoryRows(ctx, tx, "")
	if err != nil {
		return stats, err
	}
	old := map[netip.Addr]device.Device{}
	for _, r := range rows {
		if r.source == source {
			old[r.Mgmt] = r.Device
		}
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM inventory_source_devices WHERE source=?", source); err != nil {
		return stats, fmt.Errorf("catalog: replace source: %w", err)
	}
	for _, raw := range devices {
		d := raw.Normalize()
		if raw.ID == "" {
			d.ID = ""
		}
		prev, ok := old[d.Mgmt]
		switch {
		case !ok:
			stats.Added++
		case reflect.DeepEqual(d, prev):
			stats.Unchanged++
		default:
			stats.Updated++
		}
		delete(old, d.Mgmt)
		if err := putDevice(ctx, tx, record{source: source, Device: d}); err != nil {
			return stats, err
		}
	}
	stats.Removed = len(old)
	// Retiring the last upstream releases its field overrides. A manual
	// enrollment owns its address, and an explicit disable survives sync.
	if len(old) > 0 {
		const retired = `source='override' AND NOT EXISTS (
			SELECT 1 FROM inventory_source_devices AS owner WHERE owner.mgmt=inventory_source_devices.mgmt
			AND owner.source IN ('netdisco','yaml'))`
		if _, err := tx.ExecContext(ctx, "DELETE FROM inventory_source_devices WHERE removed=0 AND "+retired); err != nil {
			return stats, fmt.Errorf("catalog: retire overrides: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE inventory_source_devices SET id='',name='',platform='',vendor='',model='',version='',role='',site='',labels='{}',overrides='[]' WHERE removed=1 AND overrides NOT IN ('[]','null') AND `+retired); err != nil {
			return stats, fmt.Errorf("catalog: retire disabled identity: %w", err)
		}
	}
	return stats, validateInventory(ctx, tx)
}

func validateInventory(ctx context.Context, tx *sql.Tx) error {
	rows, err := inventoryRows(ctx, tx, "")
	if err != nil {
		return err
	}
	_, err = effective(rows, false)
	return err
}

// LastSync returns the last successful reconciliation for a source.
func (s *Store) LastSync(ctx context.Context, source string) (time.Time, error) {
	if s.db == nil {
		return time.Time{}, nil
	}
	var exists bool
	if err := s.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='catalog_sources')").Scan(&exists); err != nil {
		return time.Time{}, fmt.Errorf("catalog: inspect synchronization state: %w", err)
	}
	if !exists {
		return time.Time{}, nil
	}
	var ns sql.NullInt64
	if err := s.db.QueryRowContext(ctx, "SELECT MAX(synced_ns) FROM catalog_sources WHERE source=?", source).Scan(&ns); err != nil {
		return time.Time{}, fmt.Errorf("catalog: %w", err)
	}
	if !ns.Valid {
		return time.Time{}, nil
	}
	return time.Unix(0, ns.Int64).UTC(), nil
}

func (r *record) editFields(fields, inherit []string, patch func(*device.Device)) error {
	if patch != nil {
		patch(&r.Device)
	}
	values := domain.DeviceFields(&r.Device)
	for _, key := range inherit {
		if slices.Contains(fields, key) {
			return fmt.Errorf("字段 %q 不能同时设置并撤销", key)
		}
		switch {
		case key == "labels":
			r.Labels = nil
		case values[key] != nil:
			*values[key] = ""
		default:
			return fmt.Errorf("未知清单字段 %q", key)
		}
	}
	r.fields = slices.DeleteFunc(r.fields, func(key string) bool { return slices.Contains(inherit, key) })
	r.fields = slices.Concat(r.fields, fields)
	slices.Sort(r.fields)
	r.fields = slices.Compact(r.fields)
	return nil
}

// EditDevice changes only explicitly supplied manual fields. Removal suppresses
// the address even when subsequent synchronizations continue to return it.
func (s *Store) EditDevice(ctx context.Context, action string, addr netip.Addr, fields []string, patch func(*device.Device), inherit ...string) error {
	if !addr.IsValid() {
		return fmt.Errorf("无效管理地址 %s", addr)
	}
	addr = addr.Unmap()
	return s.write(ctx, func(tx *sql.Tx) error {
		all, err := inventoryRows(ctx, tx, addr.String())
		if err != nil {
			return err
		}
		current, err := effective(all, false)
		if err != nil {
			return err
		}
		active := slices.ContainsFunc(current, func(r DeviceEntry) bool { return r.Mgmt == addr })

		source := "override"
		if action == "add" {
			source = "manual"
		}
		r := record{source: source, Device: device.Device{Mgmt: addr}}
		if i := slices.IndexFunc(all, func(row record) bool { return (row.source == "manual" || row.source == "override") && row.Mgmt == addr }); i >= 0 {
			r = all[i]
		}
		if r.removed && action != "restore" {
			return fmt.Errorf("设备 %s 已停用，可用 swtele inventory restore %s 恢复", addr, addr)
		}
		if action == "add" && active {
			return fmt.Errorf("设备 %s 已存在", addr)
		}
		if (action == "update" || action == "remove") && !active {
			return fmt.Errorf("设备 %s 不存在", addr)
		}
		switch action {
		case "add", "update":
			if err := r.editFields(fields, inherit, patch); err != nil {
				return err
			}

		case "restore":
			return restoreDevice(ctx, tx, r, active, all)
		case "remove":
			r.removed = true
		default:
			return fmt.Errorf("未知设备操作 %q", action)
		}
		return saveManual(ctx, tx, r)
	})
}

func saveManual(ctx context.Context, tx *sql.Tx, r record) error {
	if r.source == "override" && !r.removed && len(r.fields) == 0 {
		if _, err := tx.ExecContext(ctx, "DELETE FROM inventory_source_devices WHERE mgmt=? AND source='override'", r.Mgmt.String()); err != nil {
			return fmt.Errorf("catalog: release overrides: %w", err)
		}
	} else if err := putDevice(ctx, tx, r); err != nil {
		return err
	}
	return validateInventory(ctx, tx)
}

func restoreDevice(ctx context.Context, tx *sql.Tx, r record, active bool, rows []record) error {
	if !r.removed {
		if active {
			return fmt.Errorf("设备 %s 未停用", r.Mgmt)
		}
		return fmt.Errorf("设备 %s 不在清单中，可用 swtele inventory list --disabled 查看已停用设备", r.Mgmt)
	}
	if r.source == "override" && !slices.ContainsFunc(rows, func(row record) bool {
		return row.Mgmt == r.Mgmt && (row.source == "yaml" || row.source == "netdisco")
	}) {
		if _, err := tx.ExecContext(ctx, "DELETE FROM inventory_source_devices WHERE source='override' AND mgmt=?", r.Mgmt.String()); err != nil {
			return fmt.Errorf("catalog: release disabled address: %w", err)
		}
		return nil
	}
	r.removed = false
	return saveManual(ctx, tx, r)
}

// InventorySnapshot atomically loads the effective collection targets and all
// historically managed addresses, including addresses a synchronization retired.
func (s *Store) InventorySnapshot(ctx context.Context) (devices []DeviceEntry, known map[netip.Addr]bool, err error) {
	err = s.transaction(ctx, &sql.TxOptions{ReadOnly: true}, func(tx *sql.Tx) error {
		rows, err := inventoryRows(ctx, tx, "")
		if err != nil {
			return err
		}
		if devices, err = effective(rows, false); err != nil {
			return err
		}
		known, err = knownAddresses(ctx, tx)
		return err
	})
	return devices, known, err
}

// Preview overlays the current YAML inventory in memory, without changing source rows or sync times.
func (s *Store) Preview(ctx context.Context, yaml []device.Device, includeDisabled bool) ([]DeviceEntry, error) {
	rows, err := s.previewRows(ctx, yaml, netip.Addr{})
	if err != nil {
		return nil, err
	}
	return effective(rows, includeDisabled)
}

func (s *Store) previewRows(ctx context.Context, yaml []device.Device, address netip.Addr) ([]record, error) {
	var rows []record
	if s.db != nil {
		var exists bool
		if err := s.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='inventory_source_devices' AND type='table')").Scan(&exists); err != nil {
			return nil, fmt.Errorf("catalog: inventory schema: %w", err)
		}
		if exists {
			var err error
			var filter string
			if address.IsValid() {
				filter = address.String()
			}
			rows, err = inventoryRows(ctx, s.db, filter)
			if err != nil {
				return nil, err
			}
		}
	}
	if yaml != nil {
		rows = slices.DeleteFunc(rows, func(r record) bool { return r.source == "yaml" })
		for _, d := range yaml {
			if !address.IsValid() || d.Mgmt.Unmap() == address {
				rows = append(rows, record{source: "yaml", Device: d})
			}
		}
		slices.SortStableFunc(rows, func(a, b record) int {
			rank := func(src string) int {
				switch src {
				case "netdisco":
					return 0
				case "yaml":
					return 1
				default:
					return 2
				}
			}
			return rank(a.source) - rank(b.source)
		})
	}
	return rows, nil
}

// KnownAddresses includes retired catalog members without initializing a legacy database.
func (s *Store) KnownAddresses(ctx context.Context) (map[netip.Addr]bool, error) {
	if s.db == nil {
		return map[netip.Addr]bool{}, nil
	}
	return knownAddresses(ctx, s.db)
}

func knownAddresses(ctx context.Context, q querier) (map[netip.Addr]bool, error) {
	var table string
	err := q.QueryRowContext(ctx, "SELECT name FROM sqlite_schema WHERE type='table' AND name IN ('inventory_source_devices','catalog_managed_addresses') ORDER BY name LIMIT 1").Scan(&table)
	if errors.Is(err, sql.ErrNoRows) {
		return map[netip.Addr]bool{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("catalog: managed address schema: %w", err)
	}
	query := "SELECT DISTINCT mgmt FROM inventory_source_devices"
	if table == "catalog_managed_addresses" {
		query = "SELECT mgmt FROM catalog_managed_addresses"
	}
	r, err := q.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("catalog: list managed addresses: %w", err)
	}
	defer func() { _ = r.Close() }()
	known := map[netip.Addr]bool{}
	for r.Next() {
		var raw string
		if err := r.Scan(&raw); err != nil {
			return nil, fmt.Errorf("catalog: managed address: %w", err)
		}
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			return nil, fmt.Errorf("catalog: managed address: %w", err)
		}
		known[addr] = true
	}
	if err := r.Err(); err != nil {
		return nil, fmt.Errorf("catalog: managed addresses: %w", err)
	}
	return known, nil
}
