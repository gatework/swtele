package cli

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/term"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
)

// All atomic commands resolve one root against the publication. A name, an
// inventory ID and a management IP are not general inventory selectors.
type atomicOptions struct {
	target, key, port               string
	metric, compare                 string
	maintenance, detail, eachMember bool
	vlan                            int
	depth                           int
	direction                       string
	out                             outFlags
}

func (a *app) addAtomicQueries(root *cobra.Command) {
	for _, query := range []struct{ name, description, example string }{
		{"intent", "查看端口配置意图，比较两批端口配置变化", "core01 --port GE1/0/1"},
		{"drift", "核对端口配置与运行态的偏差及证据缺口", "core01 --port GE1/0/1"},
		{"measurement", "核实单项实测值，比较两批 CRC、错包、丢弃、速率、收光或设备资源", "core01 --port GE1/0/1 --metric crc --compare 2026-12-28_20-20-00"},
		{"dependencies", "查询上下游设备依赖和双向确认的直连链路，按角色推断方向", "edge01 --direction upstream --depth 2"},
		{"redundancy", "检查链路聚合和堆叠冗余，核对活动成员与剩余链路容量", "core01 --port Bridge-Aggregation1"},
		{"maintenance", "离线推演交换机、端口或聚合组检修，核对剩余路径和风险", "SW01 Po1 --each-member"},
		{"impact", "评估下游影响，或离线推演单端口、聚合组、整机检修", "core01 --port GE1/0/1 --maintenance"},
	} {
		var o atomicOptions
		cmd := &cobra.Command{
			Use: query.name + " [设备]", Short: query.description, Args: cobra.MaximumNArgs(1),
			Long:    query.description + "。只读已发布台账，使用管理地址、设备 ID 或唯一名称。也可仅用 --device-key 和 --batch 脱敏查询。缺少观测时保留缺口。",
			Example: "  swtele " + query.name + " " + query.example,
			RunE: func(cmd *cobra.Command, args []string) error {
				if err := splitPortArg(cmd, args, &o.port); err != nil {
					return err
				}
				if len(args) != 0 {
					if cmd.Flags().Changed("target") || strings.TrimSpace(args[0]) == "" {
						return invalid("请只指定一个非空设备目标")
					}
					o.target = args[0]
				}
				o.target = strings.TrimSpace(o.target)
				return o.run(cmd, a)
			},
		}
		f := cmd.Flags()
		f.StringVar(&o.target, "target", "", "设备目标，与位置参数二选一")
		f.StringVar(&o.port, "port", "", "精确接口名，支持厂商缩写")
		f.StringVar(&o.key, "device-key", "", "与 --batch 一起定位设备，或核对目标设备的 device_key")
		o.out.command = cmd
		addFormats(cmd, &o.out.format, "text", "text", "json")
		switch query.name {
		case "intent", "drift":
			if query.name == "intent" {
				f.StringVar(&o.compare, "compare", "", "对比指定的早期台账，仅比较两次可信配置观测")
			}
		case "measurement":
			f.StringVar(&o.metric, "metric", "", "设备指标 cpu、mem、temp。其余指标需 --port。可选 "+strings.Join(workflow.MeasurementMetrics(), "、"))
			ncli.SetChoices(f.Lookup("metric"), workflow.MeasurementMetrics()...)
			f.StringVar(&o.compare, "compare", "", "对比指定的早期台账，只比较两次端点观测")
		default:
			f.IntVar(&o.out.limit, "limit", 20, "每页 1 到 100 项")
			f.IntVar(&o.out.offset, "offset", 0, "跳过的条数，续页需固定 --batch")
			if query.name != "redundancy" && query.name != "maintenance" {
				f.IntVar(&o.depth, "depth", 1, "最大拓扑深度，1 到 3 跳")
			}
			if query.name == "maintenance" || query.name == "impact" {
				o.maintenanceFlags(cmd)
			}
			if query.name == "dependencies" {
				f.StringVar(&o.direction, "direction", "both", "依赖方向，both、upstream 或 downstream")
				ncli.SetChoices(f.Lookup("direction"), "both", "upstream", "downstream")
			}
		}
		root.AddCommand(cmd)
	}
}

func (o *atomicOptions) validate(cmd *cobra.Command, batch string) error {
	f := cmd.Flags()
	o.port = strings.TrimSpace(o.port)
	switch {
	case o.target == "" && (f.Changed("target") || o.key == "" || batch == ""):
		return invalid("请指定设备，或同时使用 --device-key 和 --batch")
	case o.target == "" && f.Changed("port") && !swtele.ValidPortName(o.port):
		return invalid("请用 --port 指定受支持的准确端口名")
	case strings.ContainsAny(o.target+o.port, "*?[]\r\n\t") || f.Changed("port") && swtele.InterfaceKey(o.port) == "":
		return invalid("请指定唯一的设备和准确的接口名，不支持通配符")
	case f.Changed("device-key") && !evidence.Digest(o.key).Valid():
		return invalid("--device-key 需要上次返回的设备标识")
	case f.Changed("batch") && !bootstrap.ValidEvidenceID(batch):
		return invalid("--batch 需要有效的台账批次")
	case f.Changed("compare") && (!bootstrap.ValidEvidenceID(o.compare) || o.compare == batch):
		return invalid("--compare 需要不同的早期台账批次")
	case cmd.Name() == "intent" || cmd.Name() == "drift":
		if !swtele.ValidPortName(o.port) {
			return invalid("请用 --port 指定受支持的准确端口名")
		}
	case cmd.Name() == "measurement":
		if !slices.Contains(workflow.MeasurementMetrics(), o.metric) {
			return invalid("请用 --metric 指定指标，可选 %s", strings.Join(workflow.MeasurementMetrics(), "、"))
		}
		if workflow.MeasurementNeedsPort(o.metric) != (o.port != "") {
			return invalid("端口指标必须指定 --port，设备指标请去掉 --port")
		}
	case cmd.Name() == "impact" && !o.maintenance && (f.Changed("vlan") || f.Changed("compare") || f.Changed("each-member") || o.detail):
		return invalid("检修参数请配合 --maintenance 使用")
	case o.eachMember && o.port == "":
		return invalid("--each-member 需要指定聚合组，例如 SW01 Po1")
	case o.maintenance && f.Changed("depth"):
		return invalid("检修会检查剩余路径，请去掉仅限下游列表的 --depth")
	case o.maintenance && f.Changed("vlan") && (o.vlan < 1 || o.vlan > 4094):
		return invalid("--vlan 需要 1 到 4094 之间的编号")
	case o.maintenance && o.port != "" && !swtele.ValidPortName(o.port):
		return invalid("检修请指定准确的物理端口或聚合组名称")
	case f.Changed("depth") && (o.depth < 1 || o.depth > 3):
		return invalid("--depth 需要 1 到 3 之间的跳数")
	case f.Changed("direction") && o.direction != "both" && o.direction != "upstream" && o.direction != "downstream":
		return invalid("--direction 需要 both、upstream 或 downstream")
	case o.out.limit < 1 || o.out.limit > 100:
		return invalid("--limit 每页需要 1 到 100 项")
	case o.out.offset < 0:
		return invalid("--offset 不能为负数")
	case o.out.offset > 0 && batch == "":
		return invalid("请使用首页返回的 --batch 续页")
	}
	return nil
}

func (o *atomicOptions) run(cmd *cobra.Command, a *app) error {
	if err := o.validate(cmd, a.batch); err != nil {
		return err
	}
	ctx := cmd.Context()
	r, err := a.openResources(ctx, bootstrap.Settings{Query: true, ReadOnly: true, Pinned: true, ExistingInventory: true, NativeOnly: true})
	if err != nil {
		return o.readError(err)
	}
	single := cmd.Name() == "measurement" || cmd.Name() == "intent" || cmd.Name() == "drift"
	open := func(batch, host string) (*workflow.View, error) {
		if single {
			return r.OpenTelemetryTarget(ctx, batch, host, o.key)
		}
		return r.OpenTelemetry(ctx, batch)
	}
	v, err := open(a.batch, o.target)
	if err != nil {
		return o.readError(err)
	}
	d, candidates, err := o.device(v.Ledger)
	if len(candidates) > 1 && (cmd.Name() == "impact" || o.maintenance) && o.key == "" {
		return o.impactChoices(cmd, a, v.Ledger.Batch, candidates)
	}
	if err != nil {
		return err
	}
	if o.eachMember {
		if i := d.Interfaces.Get(o.port); i != nil && i.Kind == swtele.KindPhysical {
			return invalid("--each-member 仅适用于聚合组，模拟单个端口请去掉该选项")
		}
	}
	if !single && !o.maintenance {
		return o.network(cmd, a, v, d)
	}
	var old *workflow.View
	if o.compare != "" {
		old, err = open(o.compare, d.Identity.Mgmt.String())
		if err != nil {
			return o.readError(err)
		}
		if !v.Ledger.At.After(old.Ledger.At) {
			return invalid("--compare 需要早于目标批次的台账")
		}
	}
	if o.maintenance {
		return o.showMaintenance(cmd, a, v, d, old)
	}
	if cmd.Name() != "measurement" {
		return o.configReport(cmd.Name(), a, v, d, old)
	}
	m := v.Measurement(d, o.port, o.metric, old)
	if o.target == "" {
		publicRef(&m.Current.ObservationRef)
		if m.Previous != nil {
			publicRef(&m.Previous.ObservationRef)
		}
	}
	if a.outputFormat(o.out.format) == "json" {
		return a.invocation.WriteResult(m, o.metadata(a, v.Ledger.Batch))
	}
	printMeasurement(a, m)
	return nil
}

func (o *atomicOptions) device(l *ledger.Ledger) (*swtele.Device, []*swtele.Device, error) {
	var matches []*swtele.Device
	match := diagnosticOptions{target: o.target}
	changed := false
	for _, d := range l.Devices() {
		if o.target != "" && !match.names(d.Identity, d.Name()) {
			continue
		}
		if o.key != "" && swtele.ObservationKey(d.Identity) != o.key {
			changed = o.target != ""
			continue
		}
		matches = append(matches, d)
	}
	switch len(matches) {
	case 0:
		if changed {
			return nil, nil, term.WithIssue(invalid("设备身份已变化，请重新核实目标"), term.Issue{Code: "target_changed", Field: "device-key"})
		}
		return nil, nil, o.readError(ledger.ErrNoDevice)
	case 1:
		return matches[0], nil, nil
	default:
		return nil, matches, term.WithIssue(invalid("设备匹配不唯一，请使用管理 IP"), term.Issue{Code: "ambiguous_device", Field: "target"})
	}
}

// A storage error may include a device path, IP or rejected inventory text.
// Preserve only public causes on the key-only route, even in text mode.
func (o *atomicOptions) readError(err error) error {
	if o.target != "" {
		return friendly(err)
	}
	switch {
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded
	case errors.Is(err, ledger.ErrNoDevice):
		return term.WithIssue(errors.New("指定批次没有匹配的设备，请核对设备标识与批次"), term.Issue{Code: "device_unavailable", Field: "device-key"})
	case errors.Is(err, ledger.ErrNoBatch):
		return term.WithIssue(errors.New("未找到指定台账批次"), term.Issue{Code: "batch_unavailable"})
	case errors.Is(err, ledger.ErrRebuildRequired):
		return term.WithIssue(errors.New("指定批次需要重建"), term.Issue{Code: "rebuild_required"})
	}
	return errors.New("无法读取指定批次，请核对批次和台账状态")
}

func (o *atomicOptions) maintenanceFlags(cmd *cobra.Command) {
	f := cmd.Flags()
	cmd.Use += " [端口或聚合组]"
	if cmd.Name() == "maintenance" {
		o.maintenance = true
		ncli.SetResultSchema(cmd, "swtele.impact.v1")
		cmd.Example = "  swtele maintenance SW01 GE1/0/1\n  swtele maintenance SW01 Po1\n  swtele maintenance SW01 Po1 --each-member\n  swtele maintenance SW01"
	} else {
		f.BoolVar(&o.maintenance, "maintenance", false, "在当前台账中模拟移除设备或指定端口，核对剩余路径与缺证")
	}
	cmd.Args = cobra.MaximumNArgs(2)
	f.BoolVar(&o.eachMember, "each-member", false, "对指定聚合组的每个活动成员分别推演单根退出")
	f.BoolVar(&o.detail, "detail", false, "逐项展示检修证据与风险")
	f.IntVar(&o.vlan, "vlan", 0, "仅推演一个 VLAN，范围 1 到 4094")
	f.StringVar(&o.compare, "compare", "", "用更早批次独立复核观测变化")
}
