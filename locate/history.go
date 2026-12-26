package locate

import (
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/swtele"
)

// EndpointRevision identifies the evidence rules used to project attachment
// history. Both the journal and the SQLite projection must agree on it.
const EndpointRevision = 6

// Place is where an endpoint was attached.
type Place struct {
	Associations []Association `json:"associations,omitempty"`
	Ports        []Port        `json:"ports,omitempty"`
	Peers        []Peer        `json:"peers,omitempty"`
	Level        string        `json:"level,omitempty"`
	Confidence   Confidence    `json:"confidence,omitempty"`
	VPC          *VPCCandidate `json:"vpc_candidate,omitempty"`
	DeviceID     string        `json:"device_id,omitempty"`
	Device       string        `json:"device"`
	Mgmt         string        `json:"mgmt"`
	Port         string        `json:"port"`
	VLAN         int           `json:"vlan,omitempty"`
	Since        time.Time     `json:"since"`
}

// Record is the history of one endpoint.
type Record struct {
	Site     string    `json:"site,omitempty"`
	VRF      string    `json:"vrf,omitempty"`
	IP       string    `json:"ip"`
	MAC      string    `json:"mac"`
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`
	LastMove time.Time `json:"last_move,omitzero"`
	Batch    string    `json:"batch"`
	Place    Place     `json:"place"`
	// Moves are the previous places, most recent first.
	Moves []Place `json:"moves,omitempty"`
}

// Move is an endpoint that changed port in the latest batch.
type Move struct {
	IP, MAC  string
	From, To Place
}

// EndpointKey distinguishes equal IP and MAC pairs seen in different networks.
type EndpointKey struct {
	IP, MAC, Site, VRF string
	VLAN               int
}

// Key identifies the scoped endpoint observed here.
func (s Sighting) Key() EndpointKey {
	return EndpointKey{s.IP.Unmap().String(), s.MAC.String(), s.Site, s.VRF, s.VLAN}
}

// Key identifies the scoped endpoint represented by this retained record.
func (r *Record) Key() EndpointKey {
	ip := r.IP
	if a, err := netip.ParseAddr(ip); err == nil {
		ip = a.Unmap().String()
	}
	return EndpointKey{ip, r.MAC, r.Site, r.VRF, r.Place.VLAN}
}

// Observe merges one time-ordered observation. Only two consecutive unique
// attachments can establish a move. Alternative members are retained together.
func (r *Record) Observe(s Sighting, batch string) bool {
	if s.ObservedAt.IsZero() || !s.ObservedAt.After(r.Last) {
		return false
	}
	p := Place{
		DeviceID: s.DeviceID, Device: s.Device, Mgmt: s.Mgmt, Port: s.Port,
		VLAN: s.VLAN, Since: s.ObservedAt, Level: s.Level, Confidence: s.Confidence,
		Peers: s.Peers, Ports: s.Ports, VPC: s.VPC, Associations: s.Associations,
	}
	moved := false
	if r.Last.IsZero() {
		r.First, r.Site, r.VRF, r.IP, r.MAC = s.ObservedAt, s.Site, s.VRF, s.IP.Unmap().String(), s.MAC.String()
	} else {
		known, same := r.Place.sameAttachment(p)
		if known {
			moved = !same
			if moved {
				r.LastMove = s.ObservedAt
				r.Moves = append([]Place{r.Place}, r.Moves...)
			} else {
				p.Since = r.Place.Since
			}
		} else if r.Place.Level == p.Level && len(p.Ports) > 0 && len(r.Place.Ports) == len(p.Ports) &&
			!slices.ContainsFunc(p.Ports, func(port Port) bool {
				return !slices.ContainsFunc(r.Place.Ports, func(old Port) bool {
					return old.Mgmt == port.Mgmt && swtele.InterfaceKey(old.Interface) == swtele.InterfaceKey(port.Interface)
				})
			}) {
			p.Since = r.Place.Since
		}
	}

	r.Last, r.Batch, r.Place = s.ObservedAt, batch, p
	return moved
}

// A controller-confirmed AP change is a roam even when both APs use the same
// switch uplink. A competing learning port never establishes a move.
func (p Place) sameAttachment(other Place) (known, same bool) {
	if p.Level == "ambiguous" || other.Level == "ambiguous" || p.Confidence == Ambiguous || other.Confidence == Ambiguous || p.Confidence == Candidate || other.Confidence == Candidate {
		return false, false
	}
	if p.Level == "wireless_ap" && other.Level == "wireless_ap" {
		before, after := p.wirelessAP(), other.wirelessAP()
		if before.AP != "" && after.AP != "" {
			if before.Source != after.Source || before.VNI != 0 && after.VNI != 0 && before.VNI != after.VNI {
				return false, false
			}
			return true, before.AP == after.AP
		}
	}
	if p.Port == "" || other.Port == "" {
		return false, false
	}
	return true, (p.DeviceID == "" || other.DeviceID == "" || p.DeviceID == other.DeviceID) && p.Mgmt == other.Mgmt && swtele.InterfaceKey(p.Port) == swtele.InterfaceKey(other.Port)
}

func (p Place) wirelessAP() Association {
	for _, a := range p.Associations {
		if a.AP != "" {
			return a
		}
	}
	return Association{}
}
