package workflow

import (
	"cmp"
	"slices"
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/alert"
	"github.com/gatework/swtele/topology"
)

// CauseCandidate identifies a shared upstream worth checking. It neither
// attributes an outage to that device nor inhibits individual notifications.
type CauseCandidate struct {
	Mgmt      string    `json:"mgmt"`
	DeviceKey string    `json:"device_key"`
	Role      string    `json:"role"`
	Rule      string    `json:"rule"`
	Devices   int       `json:"devices"`
	First     time.Time `json:"first"`
	Last      time.Time `json:"last"`
	Examples  []string  `json:"example_keys"`
}

const candidateLimit = 8

type causeKey struct {
	upstream *swtele.Device
	rule     string
}

type causeObservation struct {
	mgmt, key string
	window    topology.Window
}

func correlateRecord(in DutyInput, r *alert.Record) bool {
	if r.SilenceID != "" || r.Disposition == alert.Silenced || r.State == alert.Resolved ||
		r.Port == "" || r.ObservedAt.IsZero() {
		return false
	}
	switch r.Rule {
	case "link.down", "counters.error_growth", "counters.discard_growth", "optics.rx_power", "optics.rx_margin":
		return in.Matches(r.Issue)
	}
	return false
}

// CommonCauses examines only the affected ports, not all pairs of incidents.
// Two faults on one child device cannot implicate a common upstream.
func (v *View) CommonCauses(in DutyInput) []CauseCandidate {
	if v.Graph == nil || len(in.Devices) < 3 || len(in.Records) < 2 {
		return nil
	}
	obs := v.networkEvidence()
	allowed := make(map[string]*swtele.Device, len(in.Devices))
	for _, d := range in.Devices {
		allowed[d.Identity.Mgmt.String()] = v.Ledger.ViewOf(d)
	}
	limit := 5 * time.Minute
	if skew := v.Manifest.ObservationSkew; skew > 0 {
		limit = min(limit, skew)
	}
	groups := map[causeKey][]causeObservation{}
	for i := range in.Records {
		r := &in.Records[i]
		d := allowed[r.Mgmt]
		if d == nil || !correlateRecord(in, r) || r.Generation != "" && r.Generation != obs.end(topology.End{Device: d}).DeviceKey {
			continue
		}
		for l := range v.Graph.LinksOn(d, r.Port) {
			if l.B.Device == nil || allowed[l.B.Device.Identity.Mgmt.String()] == nil || linkDirection(l) != "upstream" {
				continue
			}
			w, gap := v.checkedLink(obs, topology.Window{}.With(r.ObservedAt), l)
			if gap == "" && w.Within(limit) {
				k := causeKey{l.B.Device, r.Rule}
				groups[k] = append(groups[k], causeObservation{r.Mgmt, r.Key, w})
			}
		}
	}
	var candidates []CauseCandidate
	for k, group := range groups {
		if len(group) < 2 {
			continue
		}
		if c := sharedCause(k, group, limit); c.Devices > 1 {
			candidates = append(candidates, c)
		}
	}
	slices.SortFunc(candidates, func(a, b CauseCandidate) int {
		return cmp.Or(cmp.Compare(b.Devices, a.Devices), cmp.Compare(a.Mgmt, b.Mgmt), cmp.Compare(a.Rule, b.Rule))
	})
	return candidates[:min(candidateLimit, len(candidates))]
}

func sharedCause(k causeKey, group []causeObservation, limit time.Duration) CauseCandidate {
	id := k.upstream.Identity
	c := CauseCandidate{Mgmt: id.Mgmt.String(), DeviceKey: swtele.ObservationKey(id), Role: id.Role, Rule: k.rule}
	// Prefer tight evidence nearest the common neighbor observation. The
	// entire candidate must fit one window, not just each adjacent pair.
	slices.SortFunc(group, func(a, b causeObservation) int {
		return cmp.Or(cmp.Compare(a.window.Last.Sub(a.window.First), b.window.Last.Sub(b.window.First)), cmp.Compare(a.key, b.key))
	})
	var w topology.Window
	seen := map[string]bool{}
	for _, e := range group {
		next := w.With(e.window.First).With(e.window.Last)
		if seen[e.mgmt] || !next.Within(limit) {
			continue
		}
		w = next
		seen[e.mgmt] = true
		if len(c.Examples) < candidateLimit {
			c.Examples = append(c.Examples, e.key)
		}
	}
	c.Devices, c.First, c.Last = len(seen), w.First, w.Last
	return c
}
