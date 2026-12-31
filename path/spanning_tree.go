package path

import (
	"strings"

	"github.com/gatework/swtele"
)

// A VLAN can map to instance zero, but never to two instances. Absence of
// a row does not establish that the default instance carries the VLAN.
func mappedInstance(stp *swtele.STP, vlan int) swtele.Opt[int] {
	var match swtele.Opt[int]
	for _, inst := range stp.Instances {
		if inst.VLANs.Contains(vlan) {
			if match.OK || inst.ID < 0 || inst.ID > 4094 {
				return swtele.Opt[int]{}
			}
			match = swtele.Some(inst.ID)
		}
	}
	return match
}

func coversTree(p swtele.STPPort, mode string, vlan int, instance swtele.Opt[int]) bool {
	switch mode {
	case "stp", "rstp":
		return !p.VLAN.OK && !p.Instance.OK
	case "mst", "mstp":
		return !p.VLAN.OK && instance.OK && p.Instance == instance
	case "pvst", "pvst+", "rapid-pvst", "rapid-pvst+":
		return !p.Instance.OK && p.VLAN.OK && p.VLAN.V == vlan
	default:
		return false
	}
}

func (a *portAssessment) spanningTree(stp *swtele.STP, port, logical string, vlan int) {
	port, logical = swtele.InterfaceKey(port), swtele.InterfaceKey(logical)
	mode := strings.ToLower(strings.TrimSpace(stp.Mode))
	instance := mappedInstance(stp, vlan)
	state := ""
	for _, p := range stp.Ports {
		key := swtele.InterfaceKey(p.Port)
		if key != port && key != logical {
			continue
		}
		match := coversTree(p, mode, vlan, instance)
		if p.Down && (match || !p.Instance.OK && !p.VLAN.OK) {
			a.record("blocked", "生成树保护已关闭端口")
			return
		}
		if !match || key != logical {
			continue
		}
		if state != "" || !stp.Enabled.Or(true) {
			state = "conflict"
			continue
		}
		state = strings.ToLower(strings.TrimSpace(p.State))
		if state == "" {
			state = "unknown"
		}
	}
	switch state {
	case "forwarding":
		return
	case "blocking", "discarding", "blocked", "learning", "listening", "disabled":
		a.record("blocked", "生成树未转发")
	default:
		if state != "" || stp.Enabled.Or(true) {
			a.record("unknown", "缺少此 VLAN 对应的唯一生成树转发状态")
		}
	}
}
