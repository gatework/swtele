package diagnosis

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
)

// Observed indicates a measurement or coverage fact without a policy verdict.
const Observed = "observed"

func (s Sample) check(dim evidence.Dimension) []CheckResult {
	d := s.Device
	c := CheckResult{Subject: Subject{Device: d.Name(), Mgmt: d.Identity.Mgmt.String(), Port: s.Port}, Dimension: dim, Code: string(dim), Name: string(dim), State: Observed, Detail: "采集完整"}
	if s.Port != "" {
		switch dim {
		case swtele.DimInterfaces:
			c.Code = "link_state"
		case swtele.DimRates:
			c.Code = "util"
		case swtele.DimOptics:
			c.Code = "rx"
		}
	}
	if dim == swtele.DimVersion {
		c.Code, c.Subject.Port = "uptime", ""
	}
	status := s.Coverage.Status(dim)
	switch {
	case status == evidence.StatusUnsupported, status == evidence.StatusNotRequested && len(s.Profile) > 0 && !slices.Contains(s.Profile, dim):
		c.State, c.Detail = NotApplicable, "平台未提供此项"
	case !status.Complete():
		c.State, c.Gap, c.Detail = Unknown, string(status), "本轮证据不完整（"+string(status)+"）"
	default:
		c.At = d.CollectedAt(dim)
		if dim == swtele.DimVersion {
			s.uptime(&c)
			return []CheckResult{c}
		}
		if s.Port != "" {
			return s.interfaceChecks(c)
		}
		s.deviceCheck(&c)
	}
	return []CheckResult{c}
}

func (s Sample) deviceCheck(c *CheckResult) {
	d := s.Device
	switch c.Dimension {
	case swtele.DimInterfaces:
		c.Name = "接口"
		if d.Interfaces.Len() == 0 {
			c.State, c.Gap, c.Detail = Unknown, "interface_state_missing", "缺少接口状态"
			return
		}
		c.Detail = fmt.Sprintf("共 %d 个接口", d.Interfaces.Len())
	case swtele.DimCPU:
		maximum(c, d.System.CPU, swtele.CPULoad.Utilization)
	case swtele.DimMemory:
		maximum(c, d.System.Memory, swtele.MemoryUsage.UsedPercent)
	case swtele.DimEnvironment:
		if len(d.System.Sensors)+len(d.System.Fans)+len(d.System.PSUs) == 0 {
			c.State, c.Gap, c.Detail = Unknown, "environment_missing", "缺少环境读数"
		}
	case swtele.DimCounters:
		if s.previousCounters() == nil {
			c.State, c.Gap, c.Detail = Unknown, "baseline_unavailable", "缺少可比较的上一轮计数，无法判断增长"
		}
	}
}

func maximum[T any](c *CheckResult, items []T, read func(T) (float64, bool)) {
	peak := -1.0
	for _, item := range items {
		if x, ok := read(item); ok {
			peak = max(x, peak)
		}
	}
	if peak < 0 {
		c.State, c.Gap, c.Detail = Unknown, "value_missing", "缺少有效读数"
		return
	}
	c.Detail = fmt.Sprintf("最高使用率 %.1f%%", peak)
}

func (s Sample) interfaceChecks(c CheckResult) []CheckResult {
	p := s.Device.Interfaces.Get(s.Port)
	if p == nil {
		c.State, c.Gap, c.Detail = Unknown, "interface_missing", "本轮未找到该接口"
		return []CheckResult{c}
	}
	switch c.Dimension {
	case swtele.DimInterfaces:
		link(&c, p)
	case swtele.DimCounters:
		return s.counterChecks(c, p)
	case swtele.DimRates:
		c.Name = "端口利用率"
		load := p.Utilization(nil).Peak()
		if !load.OK || !s.Coverage.Complete(swtele.DimInterfaces) {
			c.State, c.Gap, c.Detail = Unknown, "utilization_unavailable", "缺少运行速率、流量或有效链路状态"
		} else {
			c.Detail = fmt.Sprintf("方向峰值 %.1f%%", load.V)
		}
	case swtele.DimOptics:
		optics(&c, p)
	case swtele.DimAggregates:
		if p.Aggregate != "" {
			c.Detail = "所属聚合 " + p.Aggregate
		}
	}
	return []CheckResult{c}
}

func link(c *CheckResult, p *swtele.Interface) {
	c.Name = "链路状态"
	switch {
	case p.Disabled(nil):
		c.State, c.Detail = NotApplicable, "管理关闭，请核对维护计划"
	case p.Oper == swtele.StateDown:
		c.State, c.Detail = Abnormal, "运行状态 down，需核实是否预期"
	case p.Up():
		c.State, c.Detail = Normal, "运行状态 up"
	default:
		c.State, c.Gap, c.Detail = Unknown, "interface_state_missing", "未确认 up/down 状态"
	}
	if p.Speed.OK {
		c.Detail += fmt.Sprintf("，%d bit/s", p.Speed.V)
	}
	if p.Duplex != "" {
		c.Detail += "，" + string(p.Duplex)
	}
	if p.Switching != nil && p.Switching.PVID.OK {
		c.Detail += fmt.Sprintf("，PVID %d", p.Switching.PVID.V)
	}
}

func optics(c *CheckResult, p *swtele.Interface) {
	c.Name = "收光功率"
	switch {
	case p.Optics != nil && p.Optics.DOM == swtele.DOMUnsupported:
		c.State, c.Detail = NotApplicable, "模块不支持 DOM"
	case p.Fiber.OK && !p.Fiber.V:
		c.State, c.Detail = NotApplicable, "非光口"
	default:
		c.State, c.Gap, c.Detail = Unknown, "rx_missing", "缺少模块收光读数"
		if p.Optics == nil || !p.Optics.Present {
			return
		}
		var values []string
		for _, lane := range p.Optics.Lanes {
			if x := lane.RxPower.Value; x.OK {
				values = append(values, fmt.Sprintf("通道 %d %.2f dBm", lane.Index, x.V))
			}
		}
		if len(values) > 0 {
			c.State, c.Gap, c.Detail = Observed, "", strings.Join(values, "，")
		}
	}
}

func (s Sample) previousCounters() *swtele.Device {
	prev := s.Previous
	if prev == nil || !prev.Coverage.Complete(swtele.DimInterfaces, swtele.DimCounters) || s.Device.SampleInterval(prev, swtele.DimCounters) <= 0 {
		return nil
	}
	return prev
}

func (s Sample) counterChecks(c CheckResult, p *swtele.Interface) []CheckResult {
	c.Name = "错包与丢弃增量"
	prev := s.previousCounters()
	if prev == nil || prev.Interfaces.Get(p.Name) == nil || !s.Coverage.Complete(swtele.DimInterfaces) {
		c.State, c.Gap, c.Detail = Unknown, "baseline_unavailable", "需要同一设备、同一接口、时间递增的两次有效计数"
		return []CheckResult{c}
	}
	before, after := prev.Interfaces.Get(p.Name).Counters, p.Counters
	elapsed := s.Device.SampleInterval(prev, swtele.DimCounters)
	cleared := after.ClearedDuring(elapsed)
	var out []CheckResult
	for _, item := range []struct {
		code, name    string
		old, newValue swtele.Opt[uint64]
	}{
		{"crc", "CRC", before.CRC, after.CRC},
		{"errors", "入方向错包", before.In.Errors, after.In.Errors},
		{"discards", "出方向丢弃", before.Out.Discards, after.Out.Discards},
	} {
		c.Code, c.Name = item.code, item.name
		delta := swtele.CounterDelta(item.old, item.newValue, elapsed)
		c.Gap, c.DeltaText = "", ""
		switch {
		case !item.old.OK || !item.newValue.OK:
			c.State, c.Gap, c.Detail = Unknown, "counter_missing", "缺少可比较的计数读数"
		case cleared:
			c.State, c.Gap, c.Detail = Unknown, "counter_reset", "采样期间计数器已清零，需要新基线"
		case delta.Reset:
			c.State, c.Gap, c.Detail = Unknown, "counter_reset", "计数器回退，可能已重置，需要新基线"
		default:
			c.DeltaText = strconv.FormatUint(delta.Delta.V, 10)
			c.State, c.Detail = Observed, fmt.Sprintf("%s 内 +%s", elapsed, c.DeltaText)
		}
		out = append(out, c)
	}
	return out
}

// Uptime is device-wide even for a port complaint. A decreasing value is
// evidence worth checking, not sufficient to establish a reboot or its cause.
func (s Sample) uptime(c *CheckResult) {
	c.Name = "设备运行时长"
	now, ok := s.Device.System.Uptime.Get()
	if !ok {
		c.State, c.Gap, c.Detail = Unknown, "uptime_missing", "缺少有效运行时长"
		return
	}
	c.Detail = now.String()
	if s.Previous == nil || !s.Previous.Coverage.Complete(swtele.DimVersion) || s.Device.SampleInterval(s.Previous, swtele.DimVersion) <= 0 || !s.Previous.System.Uptime.OK {
		c.State, c.Gap, c.Detail = Unknown, "baseline_unavailable", c.Detail+"，缺少可比较的上次运行时长"
		return
	}
	if old := s.Previous.System.Uptime.V; now < old {
		c.State, c.Detail = Abnormal, fmt.Sprintf("从 %s 降到 %s", old, now)
	}
}
