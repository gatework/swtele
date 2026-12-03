package cli

import (
	"cmp"
	"fmt"
	"strings"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/query"
)

func routeAttributes(n swtele.NextHop) string {
	var fields []string
	if n.Preference.OK {
		fields = append(fields, fmt.Sprintf("距离/优先级 %d", n.Preference.V))
	}
	if n.Metric.OK {
		fields = append(fields, fmt.Sprintf("度量 %d", n.Metric.V))
	}
	if n.CostTuple != "" {
		fields = append(fields, "设备原值 "+n.CostTuple)
	}
	if n.ReportedFrom.IsValid() {
		fields = append(fields, "路由信息来源 "+n.ReportedFrom.String())
	}
	if n.AdvertisingRouter.IsValid() {
		fields = append(fields, "通告路由器 ID "+n.AdvertisingRouter.String())
	}
	return strings.Join(fields, "，")
}

func routeRowAttributes(r query.RouteRow) string {
	var fields []string
	if attrs := routeAttributes(r.NextHop); attrs != "" {
		fields = append(fields, attrs)
	}
	if msg := routeSelectionText(r.Selection); msg != "" {
		fields = append(fields, msg)
	}
	for _, step := range r.Resolution {
		if msg := routeSelectionText(step.Selection); msg != "" {
			fields = append(fields, step.Prefix.String()+" "+msg)
		}
	}
	return strings.Join(fields, "　")
}

func pointLookupText(obs swtele.RouteObservation) string {
	source := strings.ToUpper(obs.Source) + " 点查"
	if !obs.Coverage.Complete() {
		return source + "　" + coverageText[obs.Coverage]
	}
	if !obs.Entry.Prefix.IsValid() {
		return source + "　无匹配"
	}
	var paths []string
	for _, hop := range obs.Entry.NextHops {
		text := strings.TrimSpace(routeDecision(hop) + " " + hop.Interface)
		if attrs := routeAttributes(hop); attrs != "" {
			text += "（" + attrs + "）"
		}
		paths = append(paths, text)
	}
	return strings.TrimSpace(source + " " + obs.Entry.Prefix.String() + " " + strings.ToUpper(string(obs.Entry.Protocol)) + " " + strings.Join(paths, "、"))
}

func renderHostEvidence(out *deviceRouteOutput, result query.RouteMatches) {
	for _, fact := range result.Gateways[:min(len(result.Gateways), routeExamples)] {
		g := fact.Gateway
		if len(g.Owners) != 1 || len(fact.Routes) == 0 {
			fmt.Fprintf(out, "网关 %s　%s\n", g.Address, fact.Reporter.Device)
			continue
		}
		o := g.Owners[0]
		t := hostRouteTable(o.Device, o.Mgmt, o.VRF, fact.Routes, "网关 "+g.Address.String())
		if len(t.Paths) == 0 {
			fmt.Fprintf(out, "网关 %s  %s  VRF %s　未取得命中路由。\n", g.Address, o.Device, o.VRF)
			continue
		}
		t.write(out)
	}
	for _, l := range result.Lookups[:min(len(result.Lookups), routeExamples*2)] {
		o := l.Observation
		vrf := cmp.Or(o.VRF, "default")
		if !o.Coverage.Complete() || !o.Entry.Prefix.IsValid() {
			fmt.Fprintf(out, "%s  VRF %s  %s\n", l.Device, vrf, pointLookupText(o))
			continue
		}
		t := deviceRouteTable{Device: l.Device, Mgmt: l.Mgmt, VRF: vrf, Source: o.Source + "_lookup"}
		for _, h := range o.Entry.NextHops {
			t.Paths = append(t.Paths, deviceRoutePath{o.Entry.Prefix, o.Entry.Protocol, h, h.Interface})
		}
		t.write(out)
	}
}

func publisherText(p *query.RoutePublisher) string {
	var owners []string
	for _, o := range p.Owners {
		owners = append(owners, o.Device+" "+o.Interface)
	}
	label := p.RouterID.String()
	if len(owners) > 0 {
		label += "（" + routeList(owners) + "）"
	}
	return label
}
