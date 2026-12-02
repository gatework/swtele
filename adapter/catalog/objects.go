package catalog

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/gatework/swtele/catalog"
)

// Object is one editable declaration. Fields are checked against its object type.
type Object struct {
	catalog.Validity
	Type, ID, Kind, Name, Scope, Mgmt, Provider, Account, Region, VPC, VRF, CIDR, From, FromPort, To, ToPort string
	Site, Fabric, Gateway, Node, Interface, CloudID                                                          string
	VLAN, VNI                                                                                                int
}

const objectColumns = "object_type,id,kind,name,scope,mgmt,provider,account,region,vpc,vrf,cidr,from_node,from_port,to_node,to_port,site,fabric,gateway,node,iface,cloud_id,vlan,vni"

type querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func objects(ctx context.Context, q querier, at int64) ([]Object, error) {
	rows, err := q.QueryContext(ctx, "SELECT "+objectColumns+",valid_from,valid_to FROM catalog_objects WHERE valid_from<=? AND (valid_to IS NULL OR valid_to>?) ORDER BY object_type,id", at, at)
	if err != nil {
		return nil, fmt.Errorf("catalog: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Object
	for rows.Next() {
		var o Object
		var from int64
		var until sql.NullInt64
		if err := rows.Scan(&o.Type, &o.ID, &o.Kind, &o.Name, &o.Scope, &o.Mgmt, &o.Provider, &o.Account, &o.Region, &o.VPC, &o.VRF, &o.CIDR, &o.From, &o.FromPort, &o.To, &o.ToPort, &o.Site, &o.Fabric, &o.Gateway, &o.Node, &o.Interface, &o.CloudID, &o.VLAN, &o.VNI, &from, &until); err != nil {
			return nil, fmt.Errorf("catalog: %w", err)
		}
		if o.Type == "subnet" {
			if p, err := catalog.ParsePrefix(o.CIDR); err == nil {
				o.CIDR = p.String()
			}
		}
		o.ValidFrom = time.Unix(0, from).UTC()
		if until.Valid {
			o.ValidTo = time.Unix(0, until.Int64).UTC()
		}
		out = append(out, o)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("catalog: read declarations: %w", err)
	}
	return out, nil
}

// Snapshot loads all current or historical declarations with a single consistent read.
func (s *Store) Snapshot(ctx context.Context, at time.Time) (catalog.Snapshot, error) {
	if s.db == nil {
		return catalog.Snapshot{}, nil
	}
	var exists bool
	if err := s.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='catalog_objects' AND type='table')").Scan(&exists); err != nil {
		return catalog.Snapshot{}, fmt.Errorf("catalog: object schema: %w", err)
	}
	if !exists {
		return catalog.Snapshot{}, nil
	}
	all, err := objects(ctx, s.db, instant(at))
	var snap catalog.Snapshot
	for _, o := range all {
		switch o.Type {
		case "scope":
			snap.Scopes = append(snap.Scopes, catalog.Scope{Validity: o.Validity, ID: o.ID, Kind: o.Kind, Name: o.Name, Provider: o.Provider, Account: o.Account, Region: o.Region, VPC: o.VPC, VRF: o.VRF, Site: o.Site, Fabric: o.Fabric})
		case "subnet":
			snap.Subnets = append(snap.Subnets, catalog.Subnet{Validity: o.Validity, ID: o.ID, Name: o.Name, Scope: o.Scope, CIDR: o.CIDR, Gateway: o.Gateway, Node: o.Node, Interface: o.Interface, CloudID: o.CloudID, VLAN: o.VLAN, VNI: o.VNI})
		case "node":
			snap.Nodes = append(snap.Nodes, catalog.Node{Validity: o.Validity, ID: o.ID, Kind: o.Kind, Name: o.Name, Scope: o.Scope, Mgmt: o.Mgmt, Provider: o.Provider, Account: o.Account, Region: o.Region, VPC: o.VPC})
		case "link":
			snap.Links = append(snap.Links, catalog.Link{Validity: o.Validity, ID: o.ID, Kind: o.Kind, From: o.From, FromPort: o.FromPort, To: o.To, ToPort: o.ToPort, Scope: o.Scope})
		}
	}
	scopes := map[string]string{}
	for _, n := range snap.Nodes {
		scopes[n.ID] = n.Scope
	}
	for i, l := range snap.Links {
		snap.Links[i].ScopeConflict = l.ConflictsWithScopes(scopes[l.From], scopes[l.To])
	}
	return snap, err
}

func (o *Object) validate(all []Object) error {
	exists := func(kind, id string) bool {
		return slices.ContainsFunc(all, func(row Object) bool { return row.Type == kind && row.ID == id })
	}
	if strings.TrimSpace(o.ID) == "" {
		return errors.New("ID 不能为空")
	}
	if o.Scope != "" && !exists("scope", o.Scope) {
		return fmt.Errorf("网络范围 %q 不存在", o.Scope)
	}
	switch o.Type {
	case "scope", "node", "link":
		if o.Kind == "" {
			return errors.New("需要 --kind")
		}
	case "subnet":
		return o.validateSubnet(all)
	default:
		return fmt.Errorf("未知对象 %q", o.Type)
	}
	if o.Mgmt != "" {
		addr, err := netip.ParseAddr(o.Mgmt)
		if err != nil {
			return fmt.Errorf("无效管理地址: %w", err)
		}
		o.Mgmt = addr.Unmap().String()
	}
	switch o.Type {
	case "node":
		for _, entry := range all {
			switch {
			case o.Scope != "" && entry.Type == "subnet" && entry.Node == o.ID && entry.Scope != o.Scope:
				return fmt.Errorf("节点 %s 的范围与已经绑定的子网 %s（%s）冲突", o.ID, entry.ID, entry.Scope)
			case entry.Type == "link" && (entry.From == o.ID || entry.To == o.ID):
				if err := entry.validateLink(all, o); err != nil {
					return err
				}
			}
		}
	case "link":
		return o.validateLink(all, nil)
	}
	return nil
}

func (o *Object) validateLink(all []Object, changedNode *Object) error {
	scope := func(id string) (string, bool) {
		if changedNode != nil && changedNode.ID == id {
			return changedNode.Scope, true
		}
		for _, row := range all {
			if row.Type == "node" && row.ID == id {
				return row.Scope, true
			}
		}
		return "", false
	}
	if o.From == "" || o.To == "" {
		return errors.New("请用 --from 和 --to 指定节点 ID")
	}
	if o.From == o.To {
		return fmt.Errorf("链路 %s 的两端都是节点 %s，请指定两个不同节点", o.ID, o.From)
	}
	from, ok := scope(o.From)
	if !ok {
		return fmt.Errorf("起点 %s 不存在", o.From)
	}
	to, ok := scope(o.To)
	if !ok {
		return fmt.Errorf("终点 %s 不存在", o.To)
	}
	link := catalog.Link{Scope: o.Scope, Kind: o.Kind}
	if link.ConflictsWithScopes(from, to) {
		return fmt.Errorf("链路 %s 的范围 %q 与端点 %s（%s）、%s（%s）冲突，请核对 --scope；跨网络连接可用 vpn、leased-line 或 cloud-interconnect", o.ID, o.Scope, o.From, from, o.To, to)
	}
	return nil
}

func (o *Object) validateSubnet(all []Object) error {
	if o.Scope == "" {
		return errors.New("子网需要 --scope")
	}
	p, err := catalog.ParsePrefix(o.CIDR)
	if err != nil {
		return fmt.Errorf("无效 CIDR %q: %w", o.CIDR, err)
	}
	o.CIDR = p.String()
	if o.Gateway != "" {
		ip, err := netip.ParseAddr(o.Gateway)
		if err != nil || !p.Contains(ip.Unmap()) {
			return errors.New("网关地址必须位于子网内")
		}
		o.Gateway = ip.Unmap().String()
	}
	if o.Node != "" {
		i := slices.IndexFunc(all, func(x Object) bool { return x.Type == "node" && x.ID == o.Node })
		if i < 0 {
			return fmt.Errorf("子网节点 %s 不存在", o.Node)
		}
		if scope := all[i].Scope; scope != "" && scope != o.Scope {
			return fmt.Errorf("子网 %s 的范围 %s 与节点 %s 的范围 %s 冲突", o.ID, o.Scope, o.Node, scope)
		}
	}
	if o.Interface != "" && o.Node == "" {
		return errors.New("子网接口需要绑定节点")
	}
	if o.VLAN < 0 || o.VLAN > 4094 || o.VNI < 0 || o.VNI > 16777215 {
		return errors.New("VLAN 或 VNI 超出有效范围")
	}

	if slices.ContainsFunc(all, func(row Object) bool {
		return row.Type == "subnet" && row.ID != o.ID && row.Scope == o.Scope && row.CIDR == o.CIDR
	}) {
		return fmt.Errorf("范围 %s 已有子网 %s", o.Scope, o.CIDR)
	}

	return nil
}

func references(all []Object, typ, id string) []string {
	var out []string
	for _, o := range all {
		if typ == "scope" && o.Scope == id || typ == "node" && (o.Node == id || o.From == id || o.To == id) {
			out = append(out, o.Type+" "+o.ID)
		}
	}
	return out
}

func validEditTime(ctx context.Context, tx *sql.Tx, now int64) error {
	var last sql.NullInt64
	if err := tx.QueryRowContext(ctx, "SELECT MAX(MAX(valid_from,COALESCE(valid_to,valid_from))) FROM catalog_objects").Scan(&last); err != nil {
		return fmt.Errorf("catalog: declaration time: %w", err)
	}
	if last.Valid && now < last.Int64 {
		return errors.New("声明时间早于最近变更，请重试")
	}
	return nil
}

// Edit commits an add, patch or removal using one transaction. Closing live
// intervals preserves the identities and dependencies visible in older batches.
func (s *Store) Edit(ctx context.Context, action, typ, id string, patch func(*Object), at time.Time) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		now := instant(at)
		if err := validEditTime(ctx, tx, now); err != nil {
			return err
		}
		all, err := objects(ctx, tx, now)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(all, func(o Object) bool { return o.Type == typ && o.ID == id })
		if action != "add" && action != "update" && action != "remove" {
			return fmt.Errorf("%w: 未知操作 %q", catalog.ErrDeclaration, action)
		}
		if action == "add" && i >= 0 {
			return fmt.Errorf("%w: %s %s 已存在", catalog.ErrDeclaration, typ, id)
		}
		if action != "add" && i < 0 {
			return fmt.Errorf("%w: %s %s 不存在", catalog.ErrDeclaration, typ, id)
		}
		if refs := references(all, typ, id); action == "remove" && len(refs) > 0 {
			return fmt.Errorf("%w: %s %s 仍被引用，请先更新或移除 %s", catalog.ErrDeclaration, typ, id, strings.Join(refs, "、"))
		}
		o := Object{Type: typ, ID: id}
		if i >= 0 {
			o = all[i]

			if _, err := tx.ExecContext(ctx, "UPDATE catalog_objects SET valid_to=? WHERE object_type=? AND id=? AND valid_to IS NULL", now, typ, id); err != nil {
				return fmt.Errorf("catalog: close declaration: %w", err)
			}
		}
		if action == "remove" {
			return nil
		}
		patch(&o)
		if err := o.validate(all); err != nil {
			return fmt.Errorf("%w: %w", catalog.ErrDeclaration, err)
		}
		_, err = tx.ExecContext(ctx, "INSERT INTO catalog_objects("+objectColumns+",valid_from) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", o.Type, o.ID, o.Kind, o.Name, o.Scope, o.Mgmt, o.Provider, o.Account, o.Region, o.VPC, o.VRF, o.CIDR, o.From, o.FromPort, o.To, o.ToPort, o.Site, o.Fabric, o.Gateway, o.Node, o.Interface, o.CloudID, o.VLAN, o.VNI, now)
		if err != nil {
			return fmt.Errorf("catalog: insert declaration: %w", err)
		}
		return nil
	})
}
