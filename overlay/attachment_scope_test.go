package overlay_test

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/overlay"
	"github.com/gatework/swtele/topology"
)

func TestWirelessControllerScope(t *testing.T) {
	t.Parallel()
	at := time.Unix(1700000000, 0)
	client := swtele.MAC{2, 0, 0, 0, 0, 1}
	session := overlay.Binding{Device: netip.MustParseAddr("192.0.2.1"), At: at, Status: evidence.StatusComplete, IP: netip.MustParseAddr("198.51.100.1"), MAC: client.String(), VLAN: 10, SSID: "office", AP: "ap-west"}
	other := session
	other.Device = netip.MustParseAddr("192.0.2.2")
	s := overlay.Snapshot{Kind: overlay.Wireless, Origin: "campus", Bindings: []overlay.Binding{session, other}}
	for _, r := range []overlay.Result{s.Lookup(session.IP, overlay.Scope{}), overlay.LocateMAC([]overlay.Snapshot{s}, client, overlay.Scope{})} {
		if !r.Ambiguous || len(r.Matches) != 2 || !r.EndpointGroups()[0].Ambiguous {
			t.Errorf("different controllers sharing an AP name must compete: %+v", r)
		}
	}
	l := ledger.New("test", at, nil)
	rows, err := overlay.EndpointObservations(t.Context(), l, topology.Build(l), locate.Options{}, []overlay.Snapshot{s})
	if err != nil || len(rows) != 1 || rows[0].Level != "ambiguous" || len(rows[0].Associations) != 2 {
		t.Errorf("history projection lost controller scope: %+v err=%v", rows, err)
	}
	s.Bindings[1].Device = session.Device
	s.Bindings[1].IP = netip.MustParseAddr("2001:db8::1")
	s.Bindings[1].BSSID = "02:00:00:00:00:09"
	if r := overlay.LocateMAC([]overlay.Snapshot{s}, client, overlay.Scope{}); r.Ambiguous || len(r.Matches) != 2 {
		t.Errorf("one AP, two IP families: %+v", r)
	}
}

func leafLedger(b overlay.Binding, at time.Time) (*ledger.Ledger, *topology.Graph) {
	d := swtele.New(device.Device{Name: "edge", Mgmt: b.Device}, at)
	mac, _ := swtele.ParseMAC(b.MAC)
	d.L2.MACs = []swtele.MACEntry{{MAC: mac, Port: b.Port, VLAN: b.VLAN, Kind: swtele.MACDynamic}}
	d.Interfaces.Ensure(b.Port).Switching = &swtele.Switchport{Mode: swtele.ModeAccess}
	for _, dim := range []evidence.Dimension{swtele.DimMAC, swtele.DimNeighbors, swtele.DimInterfaces} {
		d.Observe(dim, evidence.StatusComplete)
		d.Collect(dim, at)
	}
	l := ledger.New("test", at, []*swtele.Device{d})
	return l, topology.Build(l)
}

func singleLeaf(at time.Time) overlay.Snapshot {
	s := fabricPair(at)
	s.Bindings = s.Bindings[:2]
	s.Bindings[1].Port = "Eth1/1"
	s.VTEPs = s.VTEPs[:1]
	return s
}

func TestFabricSuppressConflictedSupportingRow(t *testing.T) {
	t.Parallel()
	at := time.Unix(1700000000, 0)
	for _, flag := range []string{"Dup", "PF"} {
		s := singleLeaf(at)
		s.Bindings[1].Flags = flag
		l, g := leafLedger(s.Bindings[1], at)
		mac, _ := swtele.ParseMAC(s.Bindings[0].MAC)
		for _, r := range []overlay.Result{s.Lookup(s.Bindings[0].IP, overlay.Scope{}, time.Minute), overlay.LocateMAC([]overlay.Snapshot{s}, mac, overlay.Scope{}, time.Minute)} {
			d := overlay.Downstream(r, l, g, locate.Options{}, time.Minute)
			level, _ := overlay.AttachmentLevel(&locate.Location{Confidence: locate.Unknown}, &r, d, time.Minute)
			if !r.Ambiguous || level != "ambiguous" || len(d) != 0 || !slices.Contains(r.Matches[0].Gaps, "duplicate_or_frozen_mac") {
				t.Errorf("%s: level %q ambiguous=%t downstream=%d gaps=%v", flag, level, r.Ambiguous, len(d), r.Matches[0].Gaps)
			}
		}
	}
}

func TestFabricSingleOwnerWindow(t *testing.T) {
	t.Parallel()
	at := time.Unix(1700000000, 0)
	const limit = 30 * time.Minute
	for _, tc := range []struct {
		name        string
		early, late time.Duration
		skew        time.Duration
		want        bool
	}{
		{"inclusive", -20 * time.Minute, 10 * time.Minute, limit, true},
		{"outside", -20 * time.Minute, 10*time.Minute + time.Nanosecond, limit, false},
		{"inverted", 20 * time.Minute, -20 * time.Minute, limit, false},
		{"disabled", -20 * time.Minute, 20 * time.Minute, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := singleLeaf(at)
			s.VTEPs[0].At = at.Add(tc.early)
			s.Bindings[1].At = at.Add(tc.late)
			r := s.Lookup(s.Bindings[0].IP, overlay.Scope{}, tc.skew)
			level, _ := overlay.AttachmentLevel(&locate.Location{Confidence: locate.Unknown}, &r, nil, tc.skew)
			if (level == "leaf_port") != tc.want {
				t.Errorf("owner and local observations span %v: got %q", tc.late-tc.early, level)
			}
		})
	}
	for _, source := range []string{"owner", "peer", "tenant", "port"} {
		t.Run(source, func(t *testing.T) {
			t.Parallel()
			s := singleLeaf(at)
			early := at.Add(-20 * time.Minute)
			switch source {
			case "owner":
				s.VTEPs[0].At = early
			case "peer":
				s.Peers[0].At = early
			case "tenant":
				s.Bindings[0].VRFAt = early
			case "port":
				s.Bindings[1].VNIAt = early
			}
			for _, late := range []time.Duration{10 * time.Minute, 20 * time.Minute} {
				l, g := leafLedger(s.Bindings[1], at.Add(late))
				r := s.Lookup(s.Bindings[0].IP, overlay.Scope{}, limit)
				d := overlay.Downstream(r, l, g, locate.Options{}, limit)
				if len(d) != 1 {
					t.Fatalf("missing leaf: %+v", d)
				}
				if _, ok := d[0].Attachment(); ok != (late == 10*time.Minute) {
					t.Errorf("wired evidence at +%v, confirmed=%t", late, ok)
				}
			}
		})
	}
}

func TestWirelessAPRequiresAlignedAddressBinding(t *testing.T) {
	t.Parallel()
	at := time.Unix(1700000000, 0)
	client := swtele.MAC{2, 0, 0, 0, 0, 1}
	ip := netip.MustParseAddr("198.51.100.4")
	wired := locate.Location{
		MAC: client, Confidence: locate.Exact,
		Access:   []locate.Port{{Mgmt: "192.0.2.1", Interface: "Eth1/2", ObservedAt: at, RoleObservedAt: at, Peers: []locate.Peer{{Kind: locate.PeerAP, Mgmt: ip}}}},
		Bindings: []locate.Binding{{Mgmt: "192.0.2.1", MAC: client, ObservedAt: at.Add(-20 * time.Minute)}},
	}
	m := overlay.Match{Kind: overlay.Wireless, AP: "west", MAC: client.String(), At: at, Status: evidence.StatusComplete,
		APs:     []overlay.AccessPoint{{IP: ip, Status: evidence.StatusComplete, At: at.Add(20 * time.Minute)}},
		APPorts: []overlay.WiredPort{{Device: netip.MustParseAddr("192.0.2.1"), Port: "Eth1/2", At: at, Status: evidence.StatusComplete}}}
	r := overlay.Result{Matches: []overlay.Match{m}}
	if level, _ := overlay.AttachmentLevel(&wired, &r, nil, 30*time.Minute); level == "wireless_ap" {
		t.Error("joined stale ARP and future AP identity through a current session")
	}
	wired.Bindings = append(wired.Bindings, locate.Binding{Mgmt: "192.0.2.1", MAC: client, ObservedAt: at})
	if level, _ := overlay.AttachmentLevel(&wired, &r, nil, 30*time.Minute); level != "wireless_ap" {
		t.Error("another, current ARP independently supports this AP")
	}
}

func TestCompetingFabricRemotesNeedConvergence(t *testing.T) {
	t.Parallel()
	at := time.Unix(1700000000, 0)
	for _, tc := range []struct {
		name                                 string
		sameOwner, missingOwner, missingPeer bool
		want                                 string
	}{
		{name: "unresolved owner", missingOwner: true, want: "ambiguous"},
		{name: "competing port without up peer", missingPeer: true, want: "ambiguous"},
		{name: "competing port with up peer", want: "ambiguous"},
		{name: "same owner, address and primary", sameOwner: true, want: "exact"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := singleLeaf(at)
			l, g := leafLedger(s.Bindings[1], at)
			other := s.Bindings[0]
			other.Remote = netip.MustParseAddr("203.0.113.22")
			if tc.sameOwner {
				other.Remote = s.VTEPs[0].Primary
			} else if !tc.missingOwner {
				v := s.VTEPs[0]
				v.Device = netip.MustParseAddr("192.0.2.22")
				v.Primary, v.Address = v.Device, other.Remote
				s.VTEPs = append(s.VTEPs, v)
				p := s.Bindings[1]
				p.Device = v.Device
				s.Bindings = append(s.Bindings, p)
			}
			if !tc.missingPeer {
				peer := s.Peers[0]
				peer.Address = other.Remote
				s.Peers = append(s.Peers, peer)
			}
			s.Bindings = append(s.Bindings, other)
			for range 2 {
				r := s.Lookup(other.IP, overlay.Scope{}, time.Minute)
				d := overlay.Downstream(r, l, g, locate.Options{}, time.Minute)
				level, _ := overlay.AttachmentLevel(&locate.Location{Confidence: locate.Unknown}, &r, d, time.Minute)
				if level != tc.want || len(r.Matches) != 2 || len(d) != 1 {
					t.Errorf("level=%s matches=%d downstream=%d want=%s", level, len(r.Matches), len(d), tc.want)
				}
				for _, m := range r.Matches {
					if tc.missingPeer && m.Remote == other.Remote && (len(m.Ports) != 1 || !slices.Contains(m.Gaps, "nve_peer_unconfirmed")) {
						t.Errorf("unverified port evidence lost: ports=%d gaps=%v", len(m.Ports), m.Gaps)
					}
				}
				slices.Reverse(s.Bindings)
			}
		})
	}
}

func TestWirelessWindowUsesConnectedARP(t *testing.T) {
	t.Parallel()
	at := time.Unix(1700000000, 0)
	ip := netip.MustParseAddr("198.51.100.7")
	mac := swtele.MAC{2, 0, 0, 0, 0, 1}
	apIP := netip.MustParseAddr("198.51.100.2")
	edge := swtele.New(device.Device{Name: "edge", Mgmt: netip.MustParseAddr("192.0.2.1")}, at)
	edge.Neighbors = []swtele.Neighbor{{LocalPort: "Eth1/1", MgmtAddr: apIP, System: "west", Capabilities: []string{"WLAN Access Point"}}}
	edge.L2.MACs = []swtele.MACEntry{{MAC: mac, VLAN: 10, Port: "Eth1/1", Kind: swtele.MACDynamic}}
	other := swtele.New(device.Device{Name: "other", Mgmt: netip.MustParseAddr("192.0.2.2")}, at)
	for _, d := range []*swtele.Device{edge, other} {
		d.L3.ARP = []swtele.ARPEntry{{IP: ip, MAC: mac, VLAN: 10}}
		for _, dim := range []evidence.Dimension{swtele.DimARP, swtele.DimMAC, swtele.DimNeighbors} {
			d.Observe(dim, evidence.StatusComplete)
			d.Collect(dim, at)
		}
	}
	edge.Collected[swtele.DimARP] = at.Add(-20 * time.Minute)
	l := ledger.New("test", at, []*swtele.Device{edge, other})
	g := topology.Build(l)
	opts := locate.Options{MaxSkew: 30 * time.Minute}
	wired := locate.New(l, g, opts).Locate(ip.String())
	if wired.WiredLevel() != "ap_uplink" || len(wired.Bindings) != 2 {
		t.Fatalf("wired setup: %+v", wired)
	}
	ev := overlay.Evidence{Device: netip.MustParseAddr("192.0.2.3"), At: at, Status: evidence.StatusComplete}
	s := overlay.Snapshot{Kind: overlay.Wireless, Origin: "campus", Bindings: []overlay.Binding{{Evidence: ev, IP: ip, MAC: mac.String(), VLAN: 10, AP: "west"}}, APs: []overlay.AccessPoint{{Evidence: ev, Name: "west", IP: apIP}}}
	for _, tc := range []struct {
		offset time.Duration
		want   string
	}{{10 * time.Minute, "wireless_ap"}, {20 * time.Minute, "ap_uplink"}} {
		s.APs[0].At = at.Add(tc.offset)
		r := s.Lookup(ip, overlay.Scope{}, opts.MaxSkew)
		overlay.AttachAPs(&r, l, g, opts.MaxSkew)
		if level, _ := overlay.AttachmentLevel(&wired, &r, nil, opts.MaxSkew); level != tc.want {
			t.Errorf("lookup: offset %v, got %s want %s", tc.offset, level, tc.want)
		}
		rows, err := overlay.EndpointObservations(t.Context(), l, g, opts, []overlay.Snapshot{s})
		if err != nil || len(rows) != 1 || rows[0].Level != tc.want {
			t.Errorf("history: got %v want %s, %v", rows, tc.want, err)
		}
	}
}

func TestFabricUnconfirmedRemoteIsNotProof(t *testing.T) {
	t.Parallel()
	at := time.Unix(1700000000, 0)
	s := singleLeaf(at)
	l, g := leafLedger(s.Bindings[1], at)
	s.Peers = nil
	r := s.Lookup(s.Bindings[0].IP, overlay.Scope{})
	d := overlay.Downstream(r, l, g, locate.Options{}, 0)
	if level, _ := overlay.AttachmentLevel(&locate.Location{Confidence: locate.Unknown}, &r, d, 0); level != "vtep" || len(d) != 0 {
		t.Errorf("disabled skew with missing NVE peer: %s downstream=%d", level, len(d))
	}
	s.VTEPs = nil
	s.Bindings[1].IP = s.Bindings[0].IP
	r = s.Lookup(s.Bindings[0].IP, overlay.Scope{}, time.Minute)
	if !r.Ambiguous {
		t.Error("unowned remote and local port are competing evidence")
	}
}
