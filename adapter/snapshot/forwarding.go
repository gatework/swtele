package snapshot

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/swtele"
)

// Forwarding reads the optional normalized forwarding tables at the root of a capture.
func (d *Dir) Forwarding(ctx context.Context) (map[netip.Addr][]swtele.ForwardingTable, error) {
	tables, err := ReadForwarding(ctx, filepath.Join(d.root, "forwarding.json"))
	if errors.Is(err, os.ErrNotExist) {
		return map[netip.Addr][]swtele.ForwardingTable{}, nil
	}
	return tables, err
}

// ReadForwarding reads the normalized per-device FIB or selected RIB supplied for a ledger build.
func ReadForwarding(ctx context.Context, path string) (map[netip.Addr][]swtele.ForwardingTable, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("读取 forwarding.json：%w", err)
	}
	defer f.Close()
	const limit = 64 << 20
	r := &io.LimitedReader{R: f, N: limit + 1}
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	start, err := dec.Token()
	if err != nil || start != json.Delim('{') {
		return nil, errors.New("forwarding.json 需要以设备管理 IP 为键的 JSON 对象")
	}
	out := make(map[netip.Addr][]swtele.ForwardingTable)
	for dec.More() {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("读取 forwarding.json：%w", err)
		}
		key, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("forwarding.json 设备键：%w", err)
		}
		raw, _ := key.(string)
		host, err := netip.ParseAddr(raw)
		if err != nil || host.Zone() != "" {
			return nil, fmt.Errorf("forwarding.json 管理地址无效：%q", raw)
		}
		host = host.Unmap()
		if _, ok := out[host]; ok {
			return nil, fmt.Errorf("forwarding.json 重复设备 %s", host)
		}
		var tables []swtele.ForwardingTable
		if err := dec.Decode(&tables); err != nil {
			return nil, fmt.Errorf("forwarding.json 设备 %s：%w", host, err)
		}
		if err := checkForwarding(tables); err != nil {
			return nil, fmt.Errorf("forwarding.json 设备 %s：%w", host, err)
		}
		out[host] = tables
	}
	if _, err := dec.Token(); err != nil {
		return nil, fmt.Errorf("forwarding.json：%w", err)
	}
	if err := dec.Decode(new(json.RawMessage)); !errors.Is(err, io.EOF) {
		return nil, errors.New("forwarding.json 在对象结束后仍有内容")
	}
	if r.N == 0 {
		return nil, errors.New("forwarding.json 超过 64 MiB")
	}
	return out, nil
}

func checkForwarding(tables []swtele.ForwardingTable) error {
	type scope struct{ vrf, family string }
	seen := map[scope]bool{}
	if tables == nil {
		return errors.New("需要转发表数组")
	}
	for i := range tables {
		t := &tables[i]
		if t.VRF == "default" {
			t.VRF = ""
		}
		key := scope{t.VRF, t.Family}
		if (t.Family != "ipv4" && t.Family != "ipv6") || t.ObservedAt.IsZero() || seen[key] || t.Entries == nil {
			return fmt.Errorf("VRF %q 需要每地址族唯一的 IPv4/IPv6 表、采样时间和 entries 数组", t.VRF)
		}
		t.ObservedAt = t.ObservedAt.UTC()
		seen[key] = true
		switch t.Coverage {
		case evidence.StatusComplete, evidence.StatusPartial:
		case evidence.StatusFailed, evidence.StatusNotRequested, evidence.StatusUnsupported:
			if len(t.Entries) != 0 {
				return errors.New("不可用的转发表不能包含路由")
			}
		case evidence.StatusUnset:
			return errors.New("缺少转发表覆盖状态")
		default:
			return fmt.Errorf("未知转发表覆盖状态 %q", t.Coverage)
		}
		if err := checkEntries(t); err != nil {
			return err
		}
	}
	return nil
}

func checkEntries(t *swtele.ForwardingTable) error {
	fib, rib := t.ObservedSource == "fib", t.ObservedSource == "rib"
	if t.ObservedSource != "" && !fib && !rib {
		return errors.New("转发表 source 仅支持 fib 或 rib")
	}
	for _, e := range t.Entries {
		if swtele.RouteFamily(e.Prefix.Addr()) != t.Family || e.Prefix != e.Prefix.Masked() {
			return fmt.Errorf("路由 %s 需要本地址族的网络前缀", e.Prefix)
		}
		verdict := e.Installed.OK || e.Selected.OK
		if e.Candidate && verdict {
			return fmt.Errorf("路由 %s 的 candidate 不能与 installed 或 selected 同时指定", e.Prefix)
		}
		if !e.Candidate && !verdict {
			return fmt.Errorf("路由 %s 需要 installed、selected 或显式 candidate 状态", e.Prefix)
		}
		fib = fib || e.Installed.OK
		rib = rib || e.Selected.OK && !e.Installed.OK
		if fib && rib {
			return errors.New("同一 VRF 的表来源与路由 installed 状态不一致，无法确定完整 FIB")
		}
		if (e.Candidate || e.Installed.Or(false) || e.Selected.Or(false)) && len(e.NextHops) == 0 {
			return fmt.Errorf("路由 %s 缺少下一跳或终止动作", e.Prefix)
		}
		for _, n := range e.NextHops {
			if !validNextHop(n, t.Family) || !validRouteAttributes(n, e.Protocol) {
				return fmt.Errorf("路由 %s 的下一跳动作 %q 或地址/接口无效", e.Prefix, n.Action)
			}
		}
	}
	return nil
}

var routeCostTuple = regexp.MustCompile(`^\[[0-9]+(/[0-9]+)+\]( \[[0-9]+(/[0-9]+)+\])?$`)

func validRouteAttributes(n swtele.NextHop, proto swtele.Protocol) bool {
	if n.ReportedFrom.IsValid() && (!usableGateway(n.ReportedFrom) || n.ReportedFrom.Zone() != "") {
		return false
	}
	if id := n.AdvertisingRouter; id.IsValid() && (proto != swtele.ProtoOSPF || !id.Is4() || !id.IsGlobalUnicast()) {
		return false
	}
	return n.CostTuple == "" || routeCostTuple.MatchString(n.CostTuple)
}

func validNextHop(n swtele.NextHop, family string) bool {
	sameFamilyGateway := swtele.RouteFamily(n.Address) == family && usableGateway(n.Address)
	switch n.Action {
	case "encap":
		return n.Interface == "" && swtele.RouteFamily(n.Address) != "" && usableGateway(n.Address) && !n.Address.IsLinkLocalUnicast()
	case "via":
		return sameFamilyGateway && n.Interface != ""
	case "recursive":
		return sameFamilyGateway && !(n.Address.Is6() && n.Address.IsLinkLocalUnicast())
	case "local":
		return !n.Address.IsValid()
	case "broadcast":
		return family == "ipv4" && !n.Address.IsValid() && n.VRF == ""
	case "connected":
		return n.Interface != "" && !n.Address.IsValid()
	case "lookup":
		return n.VRF != "" && !n.Address.IsValid() && n.Interface == ""
	case "discard":
		return !n.Address.IsValid() && n.Interface == "" && n.VRF == ""
	default:
		return false
	}
}

// An IPv6 link-local gateway additionally needs the egress interface. Scoped
// zone text is rejected by RouteFamily; the interface field carries the zone.
func usableGateway(ip netip.Addr) bool {
	return ip.IsValid() && !ip.IsUnspecified() && !ip.IsMulticast()
}
