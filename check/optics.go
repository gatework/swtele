package check

import (
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/gatework/netops/v2/assess"

	"github.com/gatework/swtele"
)

func opticsRules() []rule {
	return []rule{
		assess.Check(assess.Meta{
			ID: "optics.rx_power", Title: "光模块收光越限", Severity: assess.SeverityHigh, Category: assess.CategoryRuntime,
			Requires: dims(swtele.DimOptics, swtele.DimInterfaces),
		}, rxPower),
		assess.Check(assess.Meta{
			ID: "optics.module", Title: "端口 up 时光模块温度、电压、偏置或发光越限", Severity: assess.SeverityMedium, Category: assess.CategoryRuntime,
			Requires: dims(swtele.DimOptics, swtele.DimInterfaces),
		}, moduleHealth),
		assess.Check(assess.Meta{
			ID: "optics.rx_margin", Title: "光模块收光余量不足", Severity: assess.SeverityLow, Category: assess.CategoryRuntime,
			Requires: dims(swtele.DimOptics, swtele.DimInterfaces),
			Params:   []assess.Param{assess.Number("margin_db", 2)},
		}, rxMargin),
		assess.Check(assess.Meta{
			ID: "optics.lane_imbalance", Title: "多通道光模块各通道收光不均", Severity: assess.SeverityMedium, Category: assess.CategoryRuntime,
			Requires: dims(swtele.DimOptics, swtele.DimInterfaces),
			Params:   []assess.Param{assess.Number("spread_db", 3)},
		}, laneImbalance),
		assess.Check(assess.Meta{
			ID: "optics.link_loss", Title: "光链路衰耗过大", Severity: assess.SeverityMedium, Category: assess.CategoryRuntime,
			Requires: dims(swtele.DimOptics, swtele.DimInterfaces, swtele.DimNeighbors),
			Params:   []assess.Param{assess.Number("multimode_db", 3), assess.Number("singlemode_db", 10)},
		}, linkLoss),
		assess.Check(assess.Meta{
			ID: "optics.swapped", Title: "光模块已更换", Severity: assess.SeverityInfo, Category: assess.CategoryDrift,
			Requires: dims(swtele.DimOpticsInv),
		}, swapped),
	}
}

// rxPower: an up link receiving below its alarm or warning threshold, or
// no light at all.
func rxPower(in assess.Input[*Target]) []assess.Finding {
	t := in.Model
	var out []assess.Finding
	for _, i := range physicalUp(t.Device) {
		if !diagnosticModule(i.Optics) {
			continue
		}
		for _, l := range i.Optics.Lanes {
			lvl := l.RxPower.Level()
			if l.RxPower.Dark() {
				lvl = swtele.LevelAlarm
			}
			if lvl != swtele.LevelAlarm && lvl != swtele.LevelWarn {
				continue
			}
			dir, expected := rxLimit(l.RxPower, lvl)
			criterion := "low"
			if dir == "偏高" {
				criterion = "high"
			}
			f := finding(t, portSubject(t.Device, i.Name), "端口 up 但收光越限",
				fmt.Sprintf("通道 %d 收光 %.2f dBm %s（%s）", l.Index, l.RxPower.Value.V, dir, levelName(lvl)),
				field("rx_dbm", l.RxPower.Value.V), field("level", lvl), field("lane", l.Index))
			if l.RxPower.Dark() {
				criterion = "no_light"
			}
			f.Fields = append(f.Fields, field("criterion", criterion))
			f.Actual = fmt.Sprintf("%.2f dBm", l.RxPower.Value.V)
			f.Expected = expected
			if lvl == swtele.LevelWarn {
				f.Severity = assess.SeverityMedium
			}
			action := "清洁光纤端面、检查跳线与对端发光，必要时更换模块"
			if dir == "偏高" {
				action = "核对收光上限与对端发光功率，检查短距链路是否需要衰减器"
			}
			f.Remediation = &assess.Remediation{Summary: action, Manual: true}
			out = append(out, f)
		}
	}
	return out
}

// rxLimit uses the threshold that produced this severity. A no-light
// reading is a low signal even when the module did not publish thresholds.
func rxLimit(r swtele.Reading, lvl swtele.Level) (direction, expected string) {
	high, low := r.Th.HighWarn, r.Th.LowWarn
	if lvl == swtele.LevelAlarm {
		high, low = r.Th.HighAlarm, r.Th.LowAlarm
	}
	if !r.Dark() && high.OK && r.Value.V > high.V {
		return "偏高", fmt.Sprintf("<= %.2f dBm", high.V)
	}
	if low.OK && r.Value.V < low.V {
		return "偏低", fmt.Sprintf(">= %.2f dBm", low.V)
	}
	return "偏低", ""
}

func diagnosticModule(x *swtele.Transceiver) bool {
	return x != nil && x.Present && x.DOM != swtele.DOMUnsupported
}

func moduleHealth(in assess.Input[*Target]) []assess.Finding {
	t := in.Model
	var out []assess.Finding
	// A down port's module does not transmit or receive; its readings say
	// nothing about the link, so only up ports are graded.
	for _, i := range physicalUp(t.Device) {
		x := i.Optics
		if !diagnosticModule(x) {
			continue
		}
		check := func(what string, r swtele.Reading, unit string) {
			if lvl := r.Level(); lvl == swtele.LevelWarn || lvl == swtele.LevelAlarm {
				out = append(out, finding(t, portSubject(t.Device, i.Name), what+"越限",
					fmt.Sprintf("%s %.2f %s（%s）", what, r.Value.V, unit, levelName(lvl)), field("level", lvl), field("component", what)))
			}
		}
		check("模块温度", x.Temp, "°C")
		check("供电电压", x.Voltage, "V")
		for _, l := range x.Lanes {
			check(fmt.Sprintf("通道 %d 偏置电流", l.Index), l.Bias, "mA")
			check(fmt.Sprintf("通道 %d 发光功率", l.Index), l.TxPower, "dBm")
		}
	}
	return out
}

func rxMargin(in assess.Input[*Target]) []assess.Finding {
	t := in.Model
	limit := in.Params.Number("margin_db")
	var out []assess.Finding
	for _, i := range physicalUp(t.Device) {
		if !diagnosticModule(i.Optics) {
			continue
		}
		for _, l := range i.Optics.Lanes {
			if l.RxPower.Level() != swtele.LevelNormal || l.RxPower.Dark() {
				continue // rxPower reports it
			}
			lo := l.RxPower.Th.LowWarn
			if !lo.OK {
				lo = l.RxPower.Th.LowAlarm
			}
			if !lo.OK || !l.RxPower.Value.OK {
				continue
			}
			if m := l.RxPower.Value.V - lo.V; m < limit {
				out = append(out, finding(t, portSubject(t.Device, i.Name), "收光接近下限",
					fmt.Sprintf("通道 %d 收光 %.2f dBm，距下限 %.2f dB", l.Index, l.RxPower.Value.V, m), field("margin_db", round(m)), field("lane", l.Index)))
			}
		}
	}
	return out
}

func laneImbalance(in assess.Input[*Target]) []assess.Finding {
	t := in.Model
	spread := in.Params.Number("spread_db")
	var out []assess.Finding
	for _, i := range physicalUp(t.Device) {
		if !diagnosticModule(i.Optics) || len(i.Optics.Lanes) < 2 {
			continue
		}
		var measured []string
		lo, hi := math.Inf(1), math.Inf(-1)
		for _, l := range i.Optics.Lanes {
			if v, ok := l.RxPower.Value.Get(); ok {
				measured = append(measured, strconv.Itoa(l.Index))
				lo, hi = min(lo, v), max(hi, v)
			}
		}
		if hi-lo > spread {
			slices.Sort(measured)
			out = append(out, finding(t, portSubject(t.Device, i.Name), "通道收光差异过大",
				fmt.Sprintf("最强 %.2f dBm，最弱 %.2f dBm，相差 %.2f dB", hi, lo, hi-lo), field("spread_db", round(hi-lo)), field("lanes", strings.Join(measured, ","))))
		}
	}
	return out
}

// linkLoss estimates each direction of a confirmed link: the far end's
// transmit power minus the local receive power.
func linkLoss(in assess.Input[*Target]) []assess.Finding {
	t := in.Model
	var out []assess.Finding
	for _, link := range t.Graph.LinksOf(t.Device) {
		if !t.confirmed(link, swtele.DimOptics, swtele.DimInterfaces) {
			continue
		}
		local, remote := t.Device.Interfaces.Get(link.A.Port), link.B.Device.Interfaces.Get(link.B.Port)
		if local == nil || remote == nil || !local.Up() || !remote.Up() {
			continue
		}
		if !opticalSignal(local, remote) {
			continue
		}
		rx, tx := local.Optics.Lanes[0].RxPower.Value, remote.Optics.Lanes[0].TxPower.Value
		budget := t.lossBudget(local, remote, link.B.Device)
		if loss := tx.V - rx.V; loss > in.Params.Number(budget) {
			f := finding(t, portSubject(t.Device, local.Name), "光链路衰耗过大",
				fmt.Sprintf("对端 %s %s 发光 %.2f dBm，本端收光 %.2f dBm，衰耗 %.2f dB", link.B.Device.Name(), remote.Name, tx.V, rx.V, loss),
				field("loss_db", round(loss)), field("loss_budget", budget),
				field("peer", link.B.Device.Name()), field("peer_mgmt", link.B.Device.Identity.Mgmt), field("peer_port", remote.Name))
			f.Remediation = &assess.Remediation{Summary: "检查光纤、跳线、配线架与熔接点；确认两端模块类型与波长一致", Manual: true}
			out = append(out, f)
		}
	}
	return out
}

// lossBudget returns the policy parameter selected by this round's evidence.
// The default budget does not establish that the fiber is single-mode.
func (t *Target) lossBudget(local, remote *swtele.Interface, peer *swtele.Device) string {
	if multimode(local, t.complete(t.Device, swtele.DimOpticsInv)) ||
		multimode(remote, t.complete(peer, swtele.DimOpticsInv)) {
		return "multimode_db"
	}
	return "singlemode_db"
}

func opticalSignal(local, remote *swtele.Interface) bool {
	if !singleLane(local.Optics) || !singleLane(remote.Optics) {
		return false
	}
	rx, tx := local.Optics.Lanes[0].RxPower.Value, remote.Optics.Lanes[0].TxPower.Value
	return rx.OK && tx.OK && rx.V > swtele.NoLight && tx.V > swtele.NoLight
}

// A reciprocal neighbor identifies ports, not the physical mapping between
// parallel optical channels. Index zero is the legacy implicit first lane.
func singleLane(x *swtele.Transceiver) bool {
	return diagnosticModule(x) && len(x.Lanes) == 1 && (x.Lanes[0].Index == 0 || x.Lanes[0].Index == 1)
}

func swapped(in assess.Input[*Target]) []assess.Finding {
	t := in.Model
	if t.Prev == nil || !t.Prev.Coverage.Status(swtele.DimOpticsInv).Complete() || t.Device.SampleInterval(t.Prev, swtele.DimOpticsInv) <= 0 {
		return nil
	}
	var out []assess.Finding
	for _, i := range t.Device.Interfaces.All() {
		p := prevInterface(t, i.Name)
		if p == nil || i.Optics == nil || !i.Optics.Present || p.Optics == nil || !p.Optics.Present {
			continue
		}
		now, was := i.Optics.Inventory.Serial, p.Optics.Inventory.Serial
		if now != "" && was != "" && now != was {
			out = append(out, finding(t, portSubject(t.Device, i.Name), "光模块序列号变化",
				fmt.Sprintf("%s → %s", was, now), field("serial", now), field("previous", was)))
		}
	}
	return out
}

func round(v float64) float64 { return math.Round(v*100) / 100 }

// multimode reports a short-reach multimode module (SR, SX), whose links
// lose little: a few dB already points at a dirty or bad connector.
func multimode(i *swtele.Interface, hasInventory bool) bool {
	media := i.Media
	if hasInventory {
		media += " " + i.Optics.Inventory.Type + " " + i.Optics.Inventory.ProductID
	}
	text := strings.ToUpper(media)
	for _, k := range []string{"SR", "SX", "MM", "MULTIMODE", "OM3", "OM4"} {
		if strings.Contains(text, k) {
			return true
		}
	}
	return false
}

func levelName(l swtele.Level) string {
	if l == swtele.LevelAlarm {
		return "告警"
	}
	return "预警"
}
