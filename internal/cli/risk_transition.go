package cli

import (
	"bytes"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/topology"
)

// riskProof records the oldest required sample on each side, including
// a peer when the rule is about both ends of a cable.
type riskProof struct {
	before, after topology.Window
}

func verifyRiskTransition(before, after assessmentSide, f assess.Finding, dims []evidence.Dimension) (riskProof, string, string) {
	var proof riskProof
	if !after.view.Ledger.At.After(before.view.Ledger.At) || before.batch == after.batch {
		return proof, after.batch, "not_newer"
	}
	a, b := before.view.Manifest, after.view.Manifest
	if strings.HasPrefix(string(f.Rule), "lifecycle.") {
		if (a.LifecyclePolicy == nil) != (b.LifecyclePolicy == nil) || !bytes.Equal(a.LifecyclePolicy, b.LifecyclePolicy) {
			return proof, after.batch, "policy_changed"
		}
	} else if !bytes.Equal(a.AssessPolicy, b.AssessPolicy) {
		return proof, after.batch, "policy_changed"
	}
	if len(dims) == 0 {
		return proof, after.batch, "missing_sample"
	}
	for _, host := range patrolHosts(f) {
		ip, err := netip.ParseAddr(host)
		if err != nil {
			return proof, after.batch, "identity_changed"
		}
		prev, now := before.view.Ledger.ByMgmt(ip), after.view.Ledger.ByMgmt(ip)
		if prev == nil || !now.SameObservation(prev.Identity) ||
			prev.System.Serial != "" && now.System.Serial != "" && prev.System.Serial != now.System.Serial &&
				before.round.Status(prev, swtele.DimVersion).Complete() && after.round.Status(now, swtele.DimVersion).Complete() {
			return proof, after.batch, "identity_changed"
		}
		for _, dim := range dims {
			dim = patrolDimension(f, dim)
			x, y := before.index.Ref(prev, "", dim), after.index.Ref(now, "", dim)
			switch {
			case x.Gap != "":
				return proof, before.batch, x.Gap
			case y.Gap != "":
				return proof, after.batch, y.Gap
			case x.Source == string(cache.SourceReused):
				return proof, before.batch, "reused_sample"
			case y.Source == string(cache.SourceReused):
				return proof, after.batch, "reused_sample"
			case !y.ObservedAt.After(x.ObservedAt):
				return proof, after.batch, "not_newer"
			case dim == swtele.DimRates && !sameRiskWindow(prev, now, f.Subject.Key()):
				return proof, after.batch, "rate_window_incomparable"
			}
			proof.before = proof.before.With(x.ObservedAt)
			proof.after = proof.after.With(y.ObservedAt)
		}
	}
	return proof, "", ""
}

func sameRiskWindow(a, b *swtele.Device, port string) bool {
	x, y := a.Interfaces.Get(port), b.Interfaces.Get(port)
	return x != nil && y != nil && x.Rates.Window > 0 && x.Rates.Window == y.Rates.Window
}

func (p riskProof) resolved(f assess.Finding, before, after string) assess.Finding {
	first, last := p.before.First.UTC().Format(time.RFC3339Nano), p.after.First.UTC().Format(time.RFC3339Nano)
	f.Title = "复核通过 · " + f.Title
	f.Detail = fmt.Sprintf("上次发现 %s，本次复核 %s，同一对象未再触发该规则。", first, last)
	f.Remediation, f.Evidence, f.Expected, f.Actual = nil, nil, "", ""
	f.Verify = []string{"只读核对前后批次的观测，业务恢复需单独验证。"}
	f.Fields = append(slices.Clone(f.Fields),
		evidence.Field{Key: "change", Value: "resolved"},
		evidence.Field{Key: "previous_batch", Value: before},
		evidence.Field{Key: "batch", Value: after},
		evidence.Field{Key: "previous_observed_at", Value: first},
		evidence.Field{Key: "observed_at", Value: last})
	return f
}
