package observations

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/overlay"
)

func addFabric(ctx context.Context, s *overlay.Snapshot, c capture.Capture) *device.Config {
	sw := device.Switch{Identity: device.Identity{Mgmt: c.Host}}
	ev := map[evidence.Dimension]overlay.Evidence{}
	for _, p := range nxos.Probes() {
		switch p.Dimension {
		case device.DimConfig, device.DimNVEPeers, device.DimNVEVNIs, device.DimVPC, device.DimMACs, device.DimL2Routes, device.DimMACIPs:
		default:
			continue
		}
		o, exists := c.Output(p.Command)
		e := overlay.Evidence{Device: c.Host, Dimension: p.Dimension, At: o.RecordedAt.UTC(), Status: evidence.StatusNotRequested}
		if exists {
			e.Status = evidence.StatusFailed
			if o.OK() {
				body := nxos.Text(ctx, o)
				nxos.Observe(ctx, &sw, p.Dimension, body)
				e.Status = sw.Coverage.Status(p.Dimension)
				if body == "" && e.Status.Complete() {
					e.Status = evidence.StatusPartial
				}
			}
		}
		ev[p.Dimension] = e
		s.Evidence = append(s.Evidence, e)
	}
	projectFabric(s, &sw, ev)
	if ev[device.DimConfig].Status.Complete() {
		return sw.Config
	}
	return nil
}

func projectFabric(s *overlay.Snapshot, sw *device.Switch, ev map[evidence.Dimension]overlay.Evidence) {
	cfg := sw.Config
	if cfg != nil {
		v := overlay.VTEP{Evidence: ev[device.DimConfig]}
		v.Primary, _ = cfg.PIPAddress()
		v.Address, _ = cfg.VTEPAddress()
		if sw.State.VPC != nil && ev[device.DimVPC].Status.Complete() {
			v.Domain, v.PeerOK = sw.State.VPC.DomainID, sw.State.VPC.PeerOK
			v.VPCAt = ev[device.DimVPC].At
			for _, m := range sw.State.VPC.Members {
				if m.ID > 0 && m.Up && m.Consistent {
					v.Members = append(v.Members, overlay.VPCMember{ID: m.ID, Port: m.Port})
				}
			}
		}
		if v.Primary.IsValid() || v.Address.IsValid() {
			s.VTEPs = append(s.VTEPs, v)
		}
	}
	for _, p := range sw.State.NVEPeers {
		ip, err := netip.ParseAddr(p.Peer)
		if err == nil {
			s.Peers = append(s.Peers, overlay.Peer{Evidence: ev[device.DimNVEPeers], Address: ip, State: p.State})
		}
	}
	scopes := fabricSegments(s, sw, ev)
	addBindings(s, sw, ev, scopes)
}

type bridgeDomain struct {
	overlay.Scope
	vniAt, vrfAt time.Time
}

func fabricSegments(s *overlay.Snapshot, sw *device.Switch, ev map[evidence.Dimension]overlay.Evidence) map[int]bridgeDomain {
	cfg := sw.Config
	scopes := map[int]bridgeDomain{}
	if cfg != nil {
		for _, id := range slices.Sorted(maps.Keys(cfg.VLANs)) {
			sc := overlay.Scope{Origin: s.Origin, VLAN: int(id), VNI: int(cfg.VLANs[id].VNI)}
			if svi, ok := cfg.Interfaces[fmt.Sprintf("Vlan%d", id)]; ok {
				sc.VRF = svi.VRF
				if sc.VRF == "" {
					sc.VRF = "default"
				}
			}
			scopes[int(id)] = bridgeDomain{Scope: sc, vniAt: ev[device.DimConfig].At, vrfAt: ev[device.DimConfig].At}
			s.Segments = append(s.Segments, overlay.Segment{Evidence: ev[device.DimConfig], Scope: sc, Layer: "L2"})
		}
		for _, vrf := range slices.Sorted(maps.Keys(cfg.VRFs)) {
			if vni := int(cfg.VRFs[vrf].VNI); vni > 0 {
				s.Segments = append(s.Segments, overlay.Segment{Evidence: ev[device.DimConfig],
					Scope: overlay.Scope{Origin: s.Origin, VRF: vrf, VNI: vni}, Layer: "L3"})
			}
		}
	}
	for _, v := range sw.State.NVEVNIs {
		sc := overlay.Scope{Origin: s.Origin, VNI: int(v.VNI)}
		if strings.EqualFold(v.Layer, "L2") {
			vlan, _ := fabric.ParseVLAN(v.Domain)
			sc.VLAN = int(vlan)
			if vlan > 0 {
				base := scopes[int(vlan)]
				sc.VRF = base.VRF
				scopes[int(vlan)] = bridgeDomain{Scope: sc, vniAt: ev[device.DimNVEVNIs].At, vrfAt: base.vrfAt}
			}
		} else if strings.EqualFold(v.Layer, "L3") {
			sc.VRF = v.Domain
		}
		s.Segments = append(s.Segments, overlay.Segment{Evidence: ev[device.DimNVEVNIs], Scope: sc, Layer: v.Layer, State: v.State})
	}
	return scopes
}

func addBindings(s *overlay.Snapshot, sw *device.Switch, ev map[evidence.Dimension]overlay.Evidence, scopes map[int]bridgeDomain) {
	add := func(dim evidence.Dimension, domain, mac, ip, producer, flags string, seq int, hops []string) {
		m, err := swtele.ParseMAC(mac)
		if err != nil || m.IsZero() || m[0]&1 != 0 {
			return
		}
		vlan, _ := fabric.ParseVLAN(domain)
		sc, ok := scopes[int(vlan)]
		if !ok {
			sc.Scope = overlay.Scope{Origin: s.Origin, VLAN: int(vlan)}
		}
		b := overlay.Binding{Evidence: ev[dim], Scope: sc.Scope, VNIAt: sc.vniAt, VRFAt: sc.vrfAt, MAC: m.String(), Producer: producer, Flags: flags, Sequence: seq}
		b.IP, _ = netip.ParseAddr(ip)
		b.IP = b.IP.Unmap()
		local := strings.EqualFold(producer, "Local") || strings.EqualFold(producer, "HMM")
		if len(hops) == 0 {
			b.Local = local
			s.Bindings = append(s.Bindings, b)
			return
		}
		for _, h := range hops {
			row := b
			if addr, err := netip.ParseAddr(h); err == nil {
				row.Remote = addr
			} else if local {
				row.Local = true
				_, kind := device.CanonicalInterface(h)
				if kind == device.KindEthernet || kind == device.KindPortChannel {
					row.Port = h
				}
			}
			s.Bindings = append(s.Bindings, row)
		}
	}
	for _, r := range sw.State.MACIPs {
		add(device.DimMACIPs, r.Topology, string(r.MAC), r.IP, r.Producer, r.Flags, r.Sequence, r.NextHops)
	}
	for _, r := range sw.State.L2Routes {
		add(device.DimL2Routes, r.Topology, string(r.MAC), "", r.Producer, r.Flags, r.Sequence, r.NextHops)
	}
	for _, r := range sw.State.MACs {
		if r.RemoteVTEP != "" {
			add(device.DimMACs, strconv.Itoa(int(r.VLAN)), string(r.MAC), "", "remote", r.Marker, 0, []string{r.RemoteVTEP})
			continue
		}
		_, kind := device.CanonicalInterface(r.Port)
		if kind == device.KindEthernet || kind == device.KindPortChannel {
			add(device.DimMACs, strconv.Itoa(int(r.VLAN)), string(r.MAC), "", "Local", r.Marker, 0, []string{r.Port})
		}
	}
}
