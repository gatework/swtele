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

	"github.com/gatework/netops/evidence"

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
	seen := map[string]bool{}
	if tables == nil {
		return errors.New("需要转发表数组")
	}
	for i := range tables {
		t := &tables[i]
		if t.VRF == "default" {
			t.VRF = ""
		}
		if t.Family != "ipv4" || t.ObservedAt.IsZero() || seen[t.VRF] || t.Entries == nil {
			return fmt.Errorf("VRF %q 需要唯一的 IPv4 表、采样时间和 entries 数组", t.VRF)
		}
		t.ObservedAt = t.ObservedAt.UTC()
		seen[t.VRF] = true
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
		if err := checkEntries(t.Entries); err != nil {
			return err
		}
	}
	return nil
}

func checkEntries(entries []swtele.ForwardingEntry) error {
	for _, e := range entries {
		if e.Installed.OK != entries[0].Installed.OK {
			return errors.New("同一 VRF 的表包含有无 installed 状态的混合路由，无法确定完整 FIB")
		}
		if !e.Prefix.Addr().Is4() || e.Prefix != e.Prefix.Masked() || !e.Installed.OK && !e.Selected.OK {
			return fmt.Errorf("路由 %s 需要 IPv4 网络前缀及 installed 或 selected 状态", e.Prefix)
		}
		if (e.Installed.Or(false) || e.Selected.Or(false)) && len(e.NextHops) == 0 {
			return fmt.Errorf("路由 %s 缺少下一跳或终止动作", e.Prefix)
		}
		for _, n := range e.NextHops {
			if !validNextHop(n) {
				return fmt.Errorf("路由 %s 的下一跳动作 %q 或地址/接口无效", e.Prefix, n.Action)
			}
		}
	}
	return nil
}

func validNextHop(n swtele.NextHop) bool {
	switch n.Action {
	case "via", "recursive":
		return (n.Action == "recursive" || n.Interface != "") && n.Address.Is4() && !n.Address.IsUnspecified() && !n.Address.IsMulticast()
	case "connected", "local":
		return n.Interface != "" && !n.Address.IsValid()
	case "lookup":
		return n.VRF != "" && !n.Address.IsValid() && n.Interface == ""
	case "discard":
		return !n.Address.IsValid() && n.Interface == "" && n.VRF == ""
	default:
		return false
	}
}
