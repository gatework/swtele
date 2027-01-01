package cli

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/diagnosis"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/path"
)

func (o *diagnosticOptions) siteMatches(site string) bool {
	return o.filter.site == "" || strings.EqualFold(o.filter.site, site)
}

// Management IPs are exact, never interface addresses or name patterns.
func (o *diagnosticOptions) names(id device.Device, hostname string) bool {
	if ip, err := netip.ParseAddr(o.target); err == nil {
		return ip.Unmap() == id.Mgmt.Unmap()
	}
	return strings.EqualFold(o.target, hostname) || strings.EqualFold(o.target, id.Name) || o.target == id.ID
}

func (d *diagnosticSnapshot) device(o diagnosticOptions) error {
	matches := map[netip.Addr]string{}
	for _, dev := range d.s.devs {
		if o.names(dev.Identity, dev.Name()) {
			matches[dev.Identity.Mgmt] = dev.Name()
		}
	}
	if o.collect {
		for _, id := range o.sel.inventory(d.s.r.Inventory) {
			if o.names(id, id.Name) && o.siteMatches(id.Site) {
				matches[id.Mgmt] = id.Name
			}
		}
	}
	if len(matches) == 0 {
		return invalid("当前范围内没有匹配的设备，请核对设备名、管理 IP 和站点")
	}
	if len(matches) > 1 {
		return d.deviceCandidates(o, matches)
	}
	for mgmt := range matches {
		dev := d.s.v.Ledger.ByMgmt(mgmt)
		if dev == nil {
			d.result.Gaps = append(d.result.Gaps, "目标设备尚无台账观测")
			d.add(mgmt.String(), o.Port)
			continue
		}
		if o.Port != "" && dev.Interfaces.Get(o.Port) == nil && dev.Aggregate(o.Port) == nil && dev.Coverage.Complete(swtele.DimInterfaces) {
			return invalid("目标设备没有唯一匹配接口 %s，请核对接口名", o.Port)
		}
		d.add(mgmt.String(), o.Port)
		if o.Port != "" {
			d.peer(dev, o.Port)
		}
	}
	return nil
}

// Only candidates from the filtered ledger and explicitly selected
// inventory are visible. No candidate enters the inspection scope.
func (d *diagnosticSnapshot) deviceCandidates(o diagnosticOptions, matches map[netip.Addr]string) error {
	d.ambiguous = true
	end := diagnosticEnd{
		Batch: d.result.Batch, Query: o.target, Confidence: locate.Ambiguous, Level: string(locate.Ambiguous),
		Conclusion: fmt.Sprintf("匹配 %d 台设备，需确认管理 IP", len(matches)),
	}
	for ip, name := range matches {
		end.Candidates = append(end.Candidates, diagnosis.Subject{Device: name, Mgmt: ip.String()})
	}
	slices.SortFunc(end.Candidates, func(a, b diagnosis.Subject) int { return strings.Compare(a.Mgmt, b.Mgmt) })
	if o.collect {
		var addresses []string
		for _, c := range end.Candidates[:min(5, len(end.Candidates))] {
			addresses = append(addresses, c.Mgmt)
		}
		return invalid("匹配 %d 台设备，请先用 --site 或管理 IP 消歧（候选 %s）", len(matches), strings.Join(addresses, "、"))
	}
	d.result.Locations = append(d.result.Locations, end)
	d.result.Gaps = append(d.result.Gaps, "多个设备匹配，尚未选定诊断对象")
	return nil
}

func (d *diagnosticSnapshot) add(host, port string) {
	if host == "" {
		return
	}
	if !slices.ContainsFunc(d.scope[host], func(p string) bool { return swtele.InterfaceKey(p) == swtele.InterfaceKey(port) }) {
		d.scope[host] = append(d.scope[host], port)
	}
}

// Never expand an individual port into a neighborhood. Only a single
// reciprocal, unambiguous adjacency permits inspecting the opposite end.
func (d *diagnosticSnapshot) peer(dev *swtele.Device, port string) {
	var found *diagnosis.Subject
	for link := range d.s.v.Graph.LinksOn(dev, port) {
		if !link.ConfirmedWith() || link.A.Ambiguous || link.B.Ambiguous || link.B.Port == "" || found != nil {
			return
		}
		if swtele.InterfaceKey(link.A.Port) != swtele.InterfaceKey(port) {
			return
		}
		found = &diagnosis.Subject{Mgmt: link.B.Device.Identity.Mgmt.String(), Port: link.B.Port}
	}
	if found != nil {
		d.add(found.Mgmt, found.Port)
	}
}

func (a *app) diagnosticLocations(ctx context.Context, d *diagnosticSnapshot, o diagnosticOptions, prior *diagnosticSnapshot) error {
	args := []string{o.target}
	if o.To != "" {
		args = append(args, o.To)
	}
	view, err := a.bindAccessView(ctx, d.s, o.filter, time.Time{}, args...)
	if err != nil {
		return err
	}
	var ends []locate.Location
	for idx, target := range args {
		location, err := view.resolvePathEnd(ctx, target, o.filter)
		if err != nil {
			return err
		}
		batch := d.result.Batch
		if d.retainLocation(prior, idx, location) {
			location, batch = prior.locations[idx], prior.result.Batch
		}
		d.locations = append(d.locations, location)
		end := location.traceLocation()
		ends = append(ends, end)
		d.location(location, end, batch)
	}
	if len(ends) != 2 {
		return nil
	}
	trace := d.s.v.TraceLocations(ends[0], ends[1], d.s.v.LocationOptions())
	d.traceScope(trace)
	return nil
}

func (d *diagnosticSnapshot) traceScope(trace path.Result) {
	d.result.Path = &diagnosticPath{
		Status: trace.Status, Hops: trace.Hops, Reason: trace.Reason, Unchecked: trace.ResultStatus() == "partial",
		FromBranches: trace.FromBranches, ToBranches: trace.ToBranches, Routes: trace.Routes,
		RoutesTruncated: trace.RoutesTruncated, GatewayUnchecked: trace.GatewayUnchecked,
	}
	if d.result.Path.Unchecked {
		reason := trace.Reason
		if reason == "" {
			reason = "路径存在未核实的转发段，请确认 VLAN、STP 及路由域"
		}
		d.result.Gaps = append(d.result.Gaps, reason)
	}
	// Preserve all alternatives in the report. Never extend the inspection
	// scope based on ambiguous attachments, incomplete endpoints or ECMP.
	if d.ambiguous || d.unlocated() || trace.RoutesTruncated || len(trace.Routes) > 1 ||
		len(trace.FromBranches) > 1 || len(trace.ToBranches) > 1 {
		return
	}
	rows, _ := traceRows(trace)
	for _, hop := range rows {
		if hop.Device == nil {
			continue
		}
		for _, port := range []string{hop.In, hop.Out} {
			if port != "" {
				d.add(hop.Device.Identity.Mgmt.String(), port)
			}
		}
	}
	for _, route := range trace.Routes {
		for _, step := range route.Steps {
			if step.Mgmt.IsValid() && step.Interface != "" {
				d.add(step.Mgmt.String(), step.Interface)
			}
		}
		if host := route.Stop.Mgmt; host.IsValid() && len(d.scope[host.String()]) == 0 {
			d.add(host.String(), "")
		}
	}
}

func (d *diagnosticSnapshot) location(l located, end locate.Location, batch string) {
	point := func(p locate.Port) diagnosis.Subject {
		return diagnosis.Subject{Device: p.Device, Mgmt: p.Mgmt, Port: p.Interface}
	}
	record := diagnosticEnd{Batch: batch, Query: l.Query, Confidence: end.Confidence, Level: l.Level, Conclusion: l.conclusion()}
	switch {
	case end.Confidence == locate.Ambiguous || l.ScopeAmbiguous:
		d.ambiguous = true
		gap := "定位存在冲突，请按站点、网络范围、VLAN 或 VRF 消歧"
		if macs := end.ConflictingMACs(); !l.ScopeAmbiguous && len(macs) > 0 {
			gap = fmt.Sprintf("同一范围的 IP %s 对应 %d 个 MAC，需分别核对学习位置，尚未确认 IP 归属", end.IP, len(macs))
		}
		d.result.Gaps = append(d.result.Gaps, gap)
		for _, p := range end.Access {
			record.Candidates = append(record.Candidates, point(p))
		}
		for _, owner := range end.Owners {
			record.Candidates = append(record.Candidates, diagnosis.Subject{Mgmt: owner.Mgmt, Port: owner.Interface})
		}
	case end.Confidence == locate.Device:
		// The locator has already checked ownership in the requested
		// scope. An IP inferred from ARP may belong to another device.
		if len(end.Owners) == 1 {
			owner := end.Owners[0]
			record.Attachment = &diagnosis.Subject{Device: end.Device, Mgmt: owner.Mgmt, Port: owner.Interface}
		}
	default:
		if p, ok := end.Attachment(); ok {
			attach := point(p)
			record.Attachment = &attach
			d.locator[p.Mgmt] = true
		}
		if end.Confidence == locate.Shared {
			d.result.Gaps = append(d.result.Gaps, "仅定位到非受管设备上联口，请继续核对下游终端和接线")
		}
	}
	for _, p := range end.Candidates {
		record.Candidates = append(record.Candidates, point(p))
		d.locator[p.Mgmt] = true
	}
	if end.Confidence != locate.Device {
		for _, g := range slices.Concat(end.Gateways, end.Seen) {
			d.locator[g.Mgmt] = true
		}
	}
	if p := record.Attachment; p != nil {
		d.add(p.Mgmt, p.Port)
	} else if !d.ambiguous {
		d.result.Gaps = append(d.result.Gaps, fmt.Sprintf("%s 未确认唯一接入点，需核实 ARP、MAC 和邻居证据", end.Query))
	}
	d.result.Locations = append(d.result.Locations, record)
}

// An inspection may replace a host's model without replaying its ARP or MAC
// replies. Retain the locator round as a separately dated observation only
// when the inspected device identity is unchanged and no newer binding was
// observed. Never conceal a competing result with the previous attachment.
func (d *diagnosticSnapshot) retainLocation(prior *diagnosticSnapshot, idx int, current located) bool {
	if prior == nil || idx >= len(prior.locations) || current.ScopeAmbiguous || current.Confidence != locate.Unknown && current.Confidence != locate.GatewayOnly {
		return false
	}
	oldMAC := prior.locations[idx].MAC
	if len(current.Candidates) > 0 || !oldMAC.IsZero() && !current.MAC.IsZero() && oldMAC != current.MAC {
		return false
	}
	anchor := prior.result.Locations[idx].Attachment
	if anchor == nil {
		return false
	}
	ip, err := netip.ParseAddr(anchor.Mgmt)
	if err != nil {
		return false
	}
	target := d.s.v.Ledger.ByMgmt(ip)
	if target == nil || !prior.s.v.Ledger.ByMgmt(ip).SameObservation(target.Identity) {
		return false
	}
	round := d.s.v.Manifest.Round()
	if round.HostGap(anchor.Mgmt) != "" {
		return false
	}
	for _, dim := range []evidence.Dimension{swtele.DimMAC, swtele.DimARP, swtele.DimAddresses} {
		if round.Status(target, dim) != evidence.StatusNotRequested {
			return false
		}
	}
	return true
}
