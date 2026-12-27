package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/report"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/swtele/catalog"
	"github.com/gatework/swtele/internal/bootstrap"
)

var fieldHelp = map[string]string{
	"fabric": "Fabric 源标识", "gateway": "网关地址", "node": "关联节点", "interface": "网关接口", "cloud-id": "云子网标识", "id": "设备 ID", "name": "名称", "platform": "连接平台", "vendor": "厂商", "model": "型号", "version": "软件版本", "role": "角色", "site": "站点",
	"kind": "类型", "scope": "网络范围 ID", "mgmt": "管理地址", "provider": "云厂商", "account": "云账号", "region": "区域", "vpc": "VPC 标识", "vrf": "VRF",
	"cidr": "子网地址段", "from": "起点节点 ID", "from-port": "起点接口", "to": "终点节点 ID", "to-port": "终点接口",
}

func (a *app) networkCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "network", Short: "维护网络范围和子网"}
	cmd.AddCommand(a.objectCmd("scope", "网络范围"), a.objectCmd("subnet", "子网"))
	return cmd
}

func objectFields(typ string, o *bootstrap.CatalogObject) map[string]*string {
	switch typ {
	case "node":
		return map[string]*string{"kind": &o.Kind, "name": &o.Name, "scope": &o.Scope, "mgmt": &o.Mgmt, "provider": &o.Provider, "account": &o.Account, "region": &o.Region, "vpc": &o.VPC}
	case "link":
		return map[string]*string{"kind": &o.Kind, "scope": &o.Scope, "from": &o.From, "from-port": &o.FromPort, "to": &o.To, "to-port": &o.ToPort}
	case "scope":
		return map[string]*string{"kind": &o.Kind, "name": &o.Name, "provider": &o.Provider, "account": &o.Account, "region": &o.Region, "vpc": &o.VPC, "vrf": &o.VRF, "site": &o.Site, "fabric": &o.Fabric}
	default:
		return map[string]*string{"name": &o.Name, "scope": &o.Scope, "cidr": &o.CIDR, "gateway": &o.Gateway, "node": &o.Node, "interface": &o.Interface, "cloud-id": &o.CloudID}
	}
}

func (a *app) objectCmd(typ, title string) *cobra.Command {
	group := &cobra.Command{Use: typ, Short: "维护" + title}
	group.AddCommand(a.readObjectCmd(typ, title, false), a.readObjectCmd(typ, title, true))
	for _, action := range []string{"add", "update", "remove"} {
		group.AddCommand(a.editObjectCmd(action, typ, title))
	}
	return group
}

func (a *app) readObjectCmd(typ, title string, show bool) *cobra.Command {
	var o outFlags
	var atText, scope string
	cmd := &cobra.Command{Use: "list", Short: "列出" + title, Args: cobra.NoArgs, PreRunE: func(cmd *cobra.Command, _ []string) error {
		if cmd.Flags().Changed("batch") {
			return invalid("请用 --at 指定登记资料的历史时刻，或移除 --batch 查询当前资料")
		}
		return nil
	}}
	if show {
		cmd.Use = "show <ID>"
		if typ == "subnet" {
			cmd.Use = "show <ID|CIDR|IP>"
			cmd.Example = "  swtele network subnet show 192.0.2.16 --scope prod"
		}
		cmd.Short = "查看" + title
		cmd.Args = cobra.ExactArgs(1)
	}
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		r, err := a.resources(cmd.Context(), true, true)
		if err != nil {
			return err
		}
		at, err := queryTime(atText, r.Location)
		if err != nil {
			return err
		}
		s, err := r.Network(cmd.Context(), at)
		if err != nil {
			return err
		}
		if scope != "" && !show {
			s.Subnets = slices.DeleteFunc(s.Subnets, func(n catalog.Subnet) bool { return n.Scope != scope })
		}
		if show {
			return a.showCatalogObject(typ, title, args[0], scope, s, &o, r.Location)
		}
		return a.emitObjectList(&o, s, typ, title)
	}
	o.add(cmd, 100)
	cmd.Flags().StringVar(&atText, "at", "", "查看该时刻有效的记录")
	if typ == "subnet" {
		cmd.Flags().StringVar(&scope, "scope", "", "在此网络范围内查找子网")
	}
	return cmd
}

func (a *app) showCatalogObject(typ, title, id, scope string, s catalog.Snapshot, o *outFlags, loc *time.Location) error {
	var item any
	s.Nodes = slices.DeleteFunc(s.Nodes, func(n catalog.Node) bool { return n.ID != id })
	s.Links = slices.DeleteFunc(s.Links, func(n catalog.Link) bool { return n.ID != id })
	s.Scopes = slices.DeleteFunc(s.Scopes, func(n catalog.Scope) bool { return n.ID != id })
	if typ == "subnet" {
		s.Subnets = s.FindSubnet(id, scope)
		if len(s.Subnets) > 1 {
			var found []string
			for _, n := range s.Subnets {
				found = append(found, fmt.Sprintf("%s（%s，%s）", n.Scope, n.ID, n.CIDR))
			}
			return invalid("%s 匹配多个网络范围 %s，请用 --scope 指定范围", id, strings.Join(found, "、"))
		}
	}
	switch {
	case typ == "node" && len(s.Nodes) > 0:
		item = s.Nodes[0]
	case typ == "link" && len(s.Links) > 0:
		item = s.Links[0]
	case typ == "scope" && len(s.Scopes) > 0:
		item = s.Scopes[0]
	case typ == "subnet" && len(s.Subnets) > 0:
		item = s.Subnets[0]
	default:
		return invalid("%s %q 在指定时刻不存在，可用 swtele %s list 查看", title, id, catalogCommand(typ))
	}
	// Render all populated declaration attributes, including validity, in both output modes.
	body, err := json.Marshal(item)
	if err != nil {
		return fmt.Errorf("catalog detail: %w", err)
	}
	var props map[string]json.RawMessage
	if err = json.Unmarshal(body, &props); err != nil {
		return fmt.Errorf("catalog detail: %w", err)
	}
	t := &report.Table{Columns: []string{"字段", "值"}}
	for _, key := range slices.Sorted(maps.Keys(props)) {
		v := string(props[key])
		var str string
		if err := json.Unmarshal(props[key], &str); err == nil {
			v = str
		}
		label := key
		if translated, ok := catalogFieldNames[key]; ok {
			label = translated
		}
		if key == "valid_from" || key == "valid_to" {
			if stamp, err := time.Parse(time.RFC3339Nano, v); err == nil {
				v = stamp.In(loc).Format(time.RFC3339Nano)
			}
		}
		t.Add(label, v)
	}
	return a.emit(o, title, t, item)
}

var catalogFieldNames = map[string]string{
	"id": "ID", "name": "名称", "kind": "类型", "scope": "网络范围", "mgmt": "管理地址", "provider": "云厂商", "account": "云账号", "region": "区域", "vpc": "VPC", "vrf": "VRF", "site": "站点", "fabric": "Fabric 来源", "from": "起点节点", "to": "终点节点", "from_port": "起点接口", "to_port": "终点接口", "gateway": "网关", "node": "绑定节点", "interface": "绑定接口", "cloud_id": "云子网标识", "cidr": "CIDR", "vlan": "VLAN", "vni": "VNI", "valid_from": "生效时间", "valid_to": "失效时间", "scope_conflict": "网络范围冲突",
}

func catalogCommand(typ string) string {
	if typ == "link" || typ == "node" {
		return "topology " + typ
	}
	return "network " + typ
}

func (a *app) editObjectCmd(action, typ, title string) *cobra.Command {
	cmd := &cobra.Command{Use: action + " <ID>", Short: verb(action) + title, Args: cobra.ExactArgs(1), PreRunE: func(cmd *cobra.Command, _ []string) error {
		if a.batch != "" {
			return invalid("--batch 不能用于修改当前网络声明")
		}
		return nil
	}}
	if action == "add" {
		switch typ {
		case "link":
			cmd.Example = "  swtele topology link add uplink --from edge --to core --kind physical"
		case "scope":
			cmd.Example = "  swtele network scope add prod --kind vpc --name 生产网络"
		case "subnet":
			cmd.Example = "  swtele network subnet add web --scope prod --cidr 192.0.2.0/24"
		}
	}
	var in bootstrap.CatalogObject
	values := editFlags(cmd, action, typ, &in)
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		var keys []string
		for k := range values {
			if cmd.Flags().Changed(k) {
				keys = append(keys, k)
			}
		}
		if action == "update" && len(keys) == 0 && !cmd.Flags().Changed("vlan") && !cmd.Flags().Changed("vni") {
			return invalid("请指定要更新的字段")
		}
		r, err := a.resources(cmd.Context(), true, true)
		if err != nil {
			return err
		}
		err = r.EditNetwork(cmd.Context(), action, typ, args[0], func(o *bootstrap.CatalogObject) {
			if cmd.Flags().Changed("vlan") {
				o.VLAN = in.VLAN
			}
			if cmd.Flags().Changed("vni") {
				o.VNI = in.VNI
			}
			dest := objectFields(typ, o)
			for _, k := range keys {
				*dest[k] = *values[k]
			}
		}, a.env.Now())
		if errors.Is(err, catalog.ErrDeclaration) {
			return invalid("%v", err)
		}
		if err != nil {
			return err
		}
		if a.json {
			return a.writeQuery(map[string]string{"operation": action, "id": args[0]})
		}
		_, err = fmt.Fprintf(a.out(), "%s%s %s\n", verb(action), title, term.SingleLine(args[0]))
		return err
	}
	return cmd
}

func editFlags(cmd *cobra.Command, action, typ string, in *bootstrap.CatalogObject) map[string]*string {

	values := objectFields(typ, in)
	if action != "remove" {
		if typ == "subnet" {
			cmd.Flags().IntVar(&in.VLAN, "vlan", 0, "关联 VLAN")
			cmd.Flags().IntVar(&in.VNI, "vni", 0, "关联 VNI")
		}
		for _, k := range slices.Sorted(maps.Keys(values)) {
			cmd.Flags().StringVar(values[k], k, "", fieldHelp[k])
		}
	}
	return values
}

func (a *app) emitObjectList(o *outFlags, s catalog.Snapshot, typ, title string) error {
	var t report.Table
	switch typ {
	case "node":
		t.Columns = []string{"ID", "类型", "名称", "范围", "管理地址"}
		for _, n := range s.Nodes {
			t.Add(n.ID, n.Kind, n.Name, n.Scope, n.Mgmt)
		}
		return emitRows(a, o, title, &t, s.Nodes)
	case "link":
		t.Columns = []string{"ID", "类型", "起点", "起点接口", "终点", "终点接口", "范围", "范围核验"}
		for _, e := range s.Links {
			check := "-"
			if e.ScopeConflict {
				check = "范围冲突"
			}
			t.Add(e.ID, e.Kind, e.From, e.FromPort, e.To, e.ToPort, e.Scope, check)
		}
		return emitRows(a, o, title, &t, s.Links)
	case "scope":
		t.Columns = []string{"ID", "类型", "名称", "云厂商", "云账号", "区域", "VPC", "VRF"}
		for _, n := range s.Scopes {
			t.Add(n.ID, n.Kind, n.Name, n.Provider, n.Account, n.Region, n.VPC, n.VRF)
		}
		return emitRows(a, o, title, &t, s.Scopes)
	default:
		t.Columns = []string{"ID", "名称", "范围", "CIDR"}
		for _, n := range s.Subnets {
			t.Add(n.ID, n.Name, n.Scope, n.CIDR)
		}
		return emitRows(a, o, title, &t, s.Subnets)
	}
}

// Query times are half-open; calendar dates use the configured operator zone.
func queryTime(value string, loc *time.Location) (time.Time, error) {
	if value == "" {
		return time.Time{}, nil
	}
	if at, err := time.Parse(time.RFC3339Nano, value); err == nil {
		return at, nil
	}
	at, err := time.ParseInLocation(time.DateOnly, value, loc)
	if err != nil {
		return at, invalid("无效时间 %q，请使用 RFC3339 或 YYYY-MM-DD", value)
	}
	return at, nil
}

func verb(action string) string {
	switch action {
	case "add":
		return "添加"
	case "update":
		return "更新"
	case "restore":
		return "恢复"
	default:
		return "移除"
	}
}
