package cli

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	nboot "github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/diagnosis"
	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/internal/workflow"
)

type diagnosticOptions struct {
	diagnosis.Request
	filter                         locationFilter
	sel                            selection
	target, compare                string
	output                         outFlags
	collect, dry, detail, selected bool
	maxAge                         time.Duration
}

func (a *app) diagnoseCmd() *cobra.Command {
	var o diagnosticOptions
	cmd := &cobra.Command{
		Use: "diagnose <IP|MAC|设备> [端口]", Aliases: []string{"diag", "诊断"}, Args: cobra.RangeArgs(1, 2),
		Short:   "根据报障症状检查接入点、设备或路径，默认只读台账",
		Long:    "从已有台账解释链路、设备和转发风险。端点 IP 不作为联机地址。显式 --collect 仅按需补采清单内设备并自动复核，不能证明业务可达。",
		Example: "  swtele diag 192.0.2.10 --symptom offline\n  swtele diag edge GE1/0/1 --symptom loss --detail\n  swtele diag edge --port GE1/0/1 --compare 2026-12-28_20-20-00\n  swtele diag 192.0.2.10 --to 192.0.2.20 --collect --dry-run",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := splitPortArg(cmd, args, &o.Port); err != nil {
				return err
			}
			o.target = strings.TrimSpace(args[0])
			if err := o.validate(cmd, a); err != nil {
				return err
			}
			return a.runDiagnosis(cmd, o)
		},
	}
	f := cmd.Flags()
	f.StringVar(&o.Symptom, "symptom", "auto", "场景："+strings.Join(diagnosis.Symptoms(), "、"))
	ncli.SetChoices(f.Lookup("symptom"), diagnosis.Symptoms()...)
	f.BoolVar(&o.Device, "device", false, "按设备名、ID 或管理 IP 解释目标")
	f.StringVar(&o.Port, "port", "", "指定设备的单个接口")
	f.StringVar(&o.To, "to", "", "路径目的 IP 或 MAC")
	f.StringVar(&o.filter.site, "site", "", "限定设备站点")
	f.StringVar(&o.filter.scope, "scope", "", "端点网络范围 ID")
	f.StringVar(&o.filter.vrf, "vrf", "", "端点路由域")
	f.IntVar(&o.filter.vlan, "vlan", 0, "端点 VLAN")
	f.BoolVar(&o.detail, "detail", false, "展开检查证据、反证及未核实项")
	f.BoolVar(&o.collect, "collect", false, "对明确的清单目标按需补采运行数据并复核")
	f.BoolVar(&o.dry, "dry-run", false, "与 --collect 一起预览设备和维度，不连接设备")
	f.DurationVar(&o.maxAge, "max-age", nboot.DefaultRuntimeTTL, "补采时允许复用证据的最长期限")
	f.StringVar(&o.compare, "compare", "", "用原始故障批次复核，仅比较同一对象的新观测")
	o.output.command = cmd
	f.IntVar(&o.output.limit, "limit", 0, "JSON 诊断明细每页条数，默认全部")
	f.IntVar(&o.output.offset, "offset", 0, "JSON 诊断明细跳过的条数，续页指定 --batch")
	addFormats(cmd, &o.output.format, "text", "text", "json")
	return selectable(cmd)
}

func (o *diagnosticOptions) validate(cmd *cobra.Command, a *app) error {
	f := cmd.Flags()
	for _, name := range []string{"to", "port", "site", "scope", "vrf"} {
		if f.Changed(name) && strings.TrimSpace(f.Lookup(name).Value.String()) == "" {
			return invalid("--%s 需要指定取值", name)
		}
	}
	o.Port = strings.TrimSpace(o.Port)
	o.To = strings.TrimSpace(o.To)
	o.Device = o.Device || o.Port != "" || !diagnosticAddress(o.target)
	switch {
	case o.target == "" || strings.ContainsAny(o.target+o.Port, "*?[]\r\n\t"):
		return invalid("请指定唯一 IP、MAC、设备或接口，不能使用通配符")
	case !slices.Contains(diagnosis.Symptoms(), o.Symptom):
		return invalid("无效的报障场景，请使用 %s", strings.Join(diagnosis.Symptoms(), "、"))
	case o.To != "" && (o.Device || !diagnosticAddress(o.To)):
		return invalid("--to 需要源和目的 IP 或 MAC，不能组合 --port 或 --device")
	case o.Device && (o.filter.vrf != "" || o.filter.scope != "" || f.Changed("vlan")):
		return invalid("--scope、--vrf 和 --vlan 只用于端点定位")
	case f.Changed("vlan") && (o.filter.vlan < 1 || o.filter.vlan > 4094):
		return invalid("VLAN 需要在 1 到 4094 之间")
	case f.Changed("compare") && !bootstrap.ValidEvidenceID(o.compare):
		return invalid("--compare 需要有效的台账批次 ID")
	case o.compare != "" && (o.collect || o.compare == a.batch):
		return invalid("--compare 需要不同的已发布批次，不能与 --collect 组合")
	case o.output.paged() && (a.outputFormat(o.output.format) != "json" || o.collect):
		return invalid("诊断分页仅适用于只读 JSON 查询")
	case o.output.offset > 0 && a.batch == "":
		return invalid("诊断续页需要指定首个响应中的 --batch")
	case o.collect && (a.offline || a.batch != ""):
		return invalid("--collect 与 --offline 或 --batch 冲突")
	case !o.collect && (o.dry || f.Changed("max-age")):
		return invalid("--dry-run、--max-age 需要 --collect")
	case o.maxAge <= 0:
		return invalid("--max-age 必须为正时长")
	}
	var err error
	o.sel, err = selectDevices(cmd, nil)
	o.selected = f.Changed("select")
	return err
}

func diagnosticAddress(q string) bool {
	if ip, err := netip.ParseAddr(q); err == nil {
		return ip.Zone() == ""
	}
	m, err := swtele.ParseMAC(q)
	return err == nil && !m.IsZero()
}

type diagnosticResult struct {
	diagnosis.Report
	DryRun    bool              `json:"dry_run,omitempty"`
	Request   diagnosis.Request `json:"request"`
	Target    string            `json:"target"`
	Batch     string            `json:"batch,omitempty"`
	At        time.Time         `json:"at,omitzero"`
	Summary   string            `json:"summary"`
	Locations []diagnosticEnd   `json:"locations,omitempty"`
	Path      *diagnosticPath   `json:"path,omitempty"`
	Gaps      []string          `json:"gaps,omitempty"`
	Stages    []diagnosticStage `json:"stages,omitempty"`
	Review    *diagnosticReview `json:"review,omitempty"`
	Commands  []string          `json:"commands,omitempty"`
	Actions   []workflow.Action `json:"actions,omitempty"`
	Impact    *workflow.Impact  `json:"impact,omitempty"`
}

type diagnosticEnd = workflow.DiagnosticEnd
type diagnosticPath = workflow.DiagnosticPath
type diagnosticReview = workflow.DiagnosticReview

func (d diagnosticResult) ResultStatus() string {
	if d.DryRun {
		return "ok"
	}
	if d.Incomplete() || len(d.Gaps) > 0 || d.Review != nil && (d.Review.Status == "incomplete" || d.Review.Status == "target_changed") {
		return "partial"
	}
	return "ok"
}

func (a *app) runDiagnosis(cmd *cobra.Command, o diagnosticOptions) error {
	r, err := a.openResources(cmd.Context(), bootstrap.Settings{Query: true, ReadOnly: !o.collect || o.dry, Pinned: !o.collect, ExistingInventory: true, Kind: "runtime", NativeOnly: true})
	if err != nil {
		return err
	}
	if o.collect && r.Inventory == nil {
		return invalid("补采需要已有的设备清单")
	}
	if o.collect && !o.dry {
		finish, err := a.beginCollection(cmd, r, false, true)
		if err != nil {
			return err
		}
		defer finish()
	}
	var base *workflow.View
	if o.collect {
		base, err = r.App.CollectionBase(cmd.Context(), true)
	} else {
		base, err = r.App.Open(cmd.Context(), a.batch, true)
	}
	if err != nil {
		return friendly(err)
	}
	// Fixed pages and explicit comparisons must replay the original batch
	// without today's maintenance windows or a changing network catalog.
	query := *a
	if o.output.paged() || o.compare != "" {
		query.batch = base.Ledger.Batch
	}
	first, err := query.diagnosticSnapshot(cmd.Context(), r, base, o, nil)
	if err != nil {
		return err
	}
	last := first
	if o.compare != "" {
		if err := query.compareDiagnosis(cmd.Context(), r, first, o); err != nil {
			return err
		}
	}
	if o.collect {
		last, err = a.collectDiagnosis(cmd, first, o)
		if err != nil {
			return err
		}
	}
	last.result.DryRun = o.dry
	last.result.Commands, last.result.Actions = query.diagnosticCommands(cmd, last, o)
	if a.outputFormat(o.output.format) == "json" {
		if preview := a.previewAction(cmd.Context(), last, o); preview != nil {
			last.result.Actions = append(last.result.Actions, *preview)
		}
		a.freshness = ledgerFreshness(last.s, last.s.devs, &refreshSpec{dims: o.Dimensions()})
		if o.collect && !o.dry {
			a.freshness.Mode = "collect"
		}
		// The generic preview action would request a whole profile. Keep
		// follow-ups on the bounded diagnostic plan displayed here.
		return a.writeDiagnosis(&o.output, last.result)
	}
	a.printDiagnosis(last.result, o.detail)
	return reportedStatus(last.result.ResultStatus())
}

// Keep the complete immutable publication base separate from the selected view
// and the subjects under investigation. A scoped refresh must preserve peers
// outside the selected inventory without attributing facts to them.
type diagnosticSnapshot struct {
	base      *workflow.View
	s         *session
	scope     map[string][]string
	locator   map[string]bool
	locations []located
	review    *workflow.Review
	result    diagnosticResult
	ambiguous bool
}

func (a *app) diagnosticSnapshot(ctx context.Context, r *bootstrap.Resources, base *workflow.View, o diagnosticOptions, prior *diagnosticSnapshot) (*diagnosticSnapshot, error) {
	s := &session{r: r, clk: clock{loc: r.Location}, selected: !o.sel.flags.Empty() || o.filter.site != ""}
	s.setView(base)
	s.selectLedger(o.sel)
	if s.selected {
		s.devs = slices.DeleteFunc(s.devs, func(d *swtele.Device) bool { return !o.siteMatches(d.Identity.Site) })
		s.scopeToSelected()
	}
	snap := &diagnosticSnapshot{base: base, s: s, scope: map[string][]string{}, locator: map[string]bool{}, result: diagnosticResult{Target: o.target, Request: o.Request, Batch: base.Ledger.Batch, At: base.Ledger.At}}
	var err error
	if o.Device {
		err = snap.device(o)
	} else {
		err = a.diagnosticLocations(ctx, snap, o, prior)
	}
	if err != nil {
		return nil, err
	}
	s.devs = slices.DeleteFunc(s.devs, func(d *swtele.Device) bool { return len(snap.scope[d.Identity.Mgmt.String()]) == 0 })
	var issues []diagnosis.Issue
	var assessed []workflow.DeviceAssessment
	if len(s.devs) > 0 {
		assessed, err = s.assess(ctx)
		if err != nil {
			return nil, err
		}
		snap.review, err = s.review(assessed)
		if err != nil {
			return nil, err
		}
		issues, err = a.diagnosticIssues(ctx, s, snap.review)
		if err != nil {
			return nil, err
		}
	}
	samples := r.App.DiagnosticSamples(assessed, snap.scope)
	snap.result.Report = diagnosis.Analyze(o.Request, samples, issues)
	if o.Symptom == "intermittent" {
		for i, l := range snap.locations {
			if l.ScopeAmbiguous || l.Level != string(l.Confidence) || snap.result.Locations[i].Batch != snap.result.Batch {
				continue
			}
			if motion, ok := s.v.DiagnosticMotion(l.Location); ok {
				snap.result.Report = snap.result.WithMotion(motion)
			}
		}
	}
	if p, ok := snap.result.PrimarySubject(); ok {
		snap.result.Impact = s.v.Impact(p.Mgmt, p.Port)
	}
	snap.result.Summary = snap.result.Conclusion()
	if len(snap.result.Gaps) > 0 && len(snap.result.Issues) == 0 {
		snap.result.Summary = snap.result.Gaps[0]
	}
	return snap, nil
}
