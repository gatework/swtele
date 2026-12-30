package check

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
)

// errorCounters pairs each error counter with its direction.
var errorCounters = []struct {
	name     string
	get      func(*swtele.Interface) swtele.Opt[uint64]
	outbound bool
}{
	{"CRC", func(i *swtele.Interface) swtele.Opt[uint64] { return i.Counters.CRC }, false},
	{"input_errors", func(i *swtele.Interface) swtele.Opt[uint64] { return i.Counters.In.Errors }, false},
	{"giants", func(i *swtele.Interface) swtele.Opt[uint64] { return i.Counters.Giants }, false},
	{"runts", func(i *swtele.Interface) swtele.Opt[uint64] { return i.Counters.Runts }, false},
	{"output_errors", func(i *swtele.Interface) swtele.Opt[uint64] { return i.Counters.Out.Errors }, true},
}

func counterRules() []rule {
	return []rule{
		assess.Check(assess.Meta{
			ID: "counters.error_growth", Title: "端口错包增长", Severity: assess.SeverityHigh, Category: assess.CategoryRuntime,
			Requires: dims(swtele.DimCounters, swtele.DimInterfaces),
			Params:   []assess.Param{assess.Integer("min_delta", 10), assess.Number("min_ratio", 1e-6)},
		}, errorGrowth),
		assess.Check(assess.Meta{
			ID: "counters.error_history", Title: "端口历史错包累计较多", Severity: assess.SeverityLow, Category: assess.CategoryRuntime,
			Requires: dims(swtele.DimCounters, swtele.DimInterfaces),
			Params:   []assess.Param{assess.Integer("min_errors", 1000), assess.Number("min_ratio", 1e-5)},
		}, errorHistory),
		assess.Check(assess.Meta{
			ID: "counters.discard_growth", Title: "端口出方向丢包增长（拥塞）", Severity: assess.SeverityMedium, Category: assess.CategoryCapacity,
			Requires: dims(swtele.DimCounters, swtele.DimInterfaces),
			Params:   []assess.Param{assess.Integer("min_delta", 1000)},
		}, discardGrowth),
		assess.Check(assess.Meta{
			ID: "capacity.utilization", Title: "端口利用率过高", Severity: assess.SeverityMedium, Category: assess.CategoryCapacity,
			Requires: dims(swtele.DimRates, swtele.DimInterfaces),
			Params:   []assess.Param{assess.Number("percent", 80)},
		}, utilization),
	}
}

func errorGrowth(in assess.Input[*Target]) []assess.Finding {
	t := in.Model
	elapsed := t.Elapsed()
	if elapsed == 0 {
		return nil
	}
	minDelta, minRatio := uint64(max(in.Params.Integer("min_delta"), 1)), in.Params.Number("min_ratio")
	var out []assess.Finding
	for _, i := range t.Device.Interfaces.All() {
		p := prevInterface(t, i.Name)
		if p == nil || i.Kind != swtele.KindPhysical || i.Counters.ClearedDuring(elapsed) {
			continue
		}
		inPkts := swtele.CounterDelta(p.Counters.In.Packets, i.Counters.In.Packets, elapsed).Delta
		outPkts := swtele.CounterDelta(p.Counters.Out.Packets, i.Counters.Out.Packets, elapsed).Delta
		var grew []string
		var counters []evidence.Field
		for _, c := range errorCounters {
			d := swtele.CounterDelta(c.get(p), c.get(i), elapsed).Delta
			if !d.OK || d.V < minDelta {
				continue
			}
			pkts := inPkts
			if c.outbound {
				pkts = outPkts
			}
			if pkts.Or(0) > 0 && float64(d.V)/float64(pkts.V) < minRatio {
				continue
			}
			detail := fmt.Sprintf("%s +%d", c.name, d.V)
			if pkts.Or(0) == 0 {
				detail += "（比率待核）"
				counters = append(counters, field("ratio_unavailable", c.name))
			}
			grew = append(grew, detail)
			counters = append(counters, field("counter", c.name))
		}
		if len(grew) == 0 {
			continue
		}
		f := finding(t, portSubject(t.Device, i.Name), "错包增长",
			fmt.Sprintf("%s 内：%s", elapsed.Round(time.Minute), strings.Join(grew, "，")), append(counters, field("elapsed", elapsed.Round(time.Second)))...)
		f.Remediation = &assess.Remediation{Summary: "CRC 增长多为线缆、光模块或光纤问题：对照 optics 结果与对端端口逐段排查；giants 多为 MTU 不一致", Manual: true}
		out = append(out, f)
	}
	return out
}

func errorHistory(in assess.Input[*Target]) []assess.Finding {
	t := in.Model
	minErrors, minRatio := uint64(max(1, in.Params.Integer("min_errors"))), in.Params.Number("min_ratio")
	var out []assess.Finding
	for _, i := range t.Device.Interfaces.All() {
		if i.Kind != swtele.KindPhysical {
			continue
		}
		c := i.Counters
		total := c.InboundErrors()
		if !total.OK || total.V < minErrors || c.In.Packets.Or(0) > 0 && float64(total.V)/float64(c.In.Packets.V) < minRatio {
			continue
		}
		var detail []string
		var fields []evidence.Field
		for _, counter := range []struct {
			key, label string
			value      swtele.Opt[uint64]
		}{{"crc", "CRC", c.CRC}, {"input_errors", "输入错误", c.In.Errors}, {"input_packets", "输入包", c.In.Packets}} {
			if counter.value.OK {
				detail = append(detail, counter.label+" "+strconv.FormatUint(counter.value.V, 10))
				fields = append(fields, field(counter.key, counter.value.V))
			}
		}
		out = append(out, finding(t, portSubject(t.Device, i.Name), "历史错包累计", "自上次清零累计 "+strings.Join(detail, "、"), fields...))
	}
	return out
}

func discardGrowth(in assess.Input[*Target]) []assess.Finding {
	t := in.Model
	elapsed := t.Elapsed()
	if elapsed == 0 {
		return nil
	}
	minDelta := uint64(max(1, in.Params.Integer("min_delta")))
	var out []assess.Finding
	for _, i := range t.Device.Interfaces.All() {
		p := prevInterface(t, i.Name)
		if p == nil || i.Counters.ClearedDuring(elapsed) {
			continue
		}
		if d := swtele.CounterDelta(p.Counters.Out.Discards, i.Counters.Out.Discards, elapsed).Delta; d.OK && d.V >= minDelta {
			out = append(out, finding(t, portSubject(t.Device, i.Name), "出方向丢包增长",
				fmt.Sprintf("%s 内丢弃 %d 个报文", elapsed.Round(time.Minute), d.V), field("discards", d.V)))
		}
	}
	return out
}

func utilization(in assess.Input[*Target]) []assess.Finding {
	t := in.Model
	limit := in.Params.Number("percent")
	var out []assess.Finding
	for _, i := range t.Device.Interfaces.All() {
		load := i.Utilization(nil)
		for _, dir := range []struct {
			name string
			pct  swtele.Opt[float64]
		}{{"入", load.In}, {"出", load.Out}} {
			if dir.pct.OK && dir.pct.V >= limit {
				out = append(out, finding(t, portSubject(t.Device, i.Name), "利用率过高",
					fmt.Sprintf("%s方向 %.1f%%（%s 平均）", dir.name, dir.pct.V, i.Rates.Window), field("percent", round(dir.pct.V)), field("direction", dir.name)))
			}
		}
	}
	return out
}
