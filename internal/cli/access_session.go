package cli

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/swtele/catalog"
	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/overlay"
)

func (a *app) accessView(cmd *cobra.Command, f locationFilter, targets ...string) (*accessView, error) {
	if f.vlan < 0 || f.vlan > 4094 || f.vni < 0 || f.vni > 16777215 {
		return nil, invalid("VLAN 或 VNI 超出范围")
	}
	var s *session
	var at time.Time
	var err error
	if f.at == "" {
		s, err = a.querySession(cmd, nil, false, targets)
	} else {
		spec := a.refresh[cmd]
		if a.batch != "" || spec != nil && (spec.live || spec.collect) {
			return nil, invalid("--at 与 --batch 或联机采集冲突")
		}
		r, readErr := a.openResources(cmd.Context(), bootstrap.Settings{Query: true, Pinned: true, ReadOnly: true})
		if readErr != nil {
			return nil, readErr
		}
		at, err = queryTime(f.at, r.Location)
		if err == nil {
			s, err = a.accessSession(cmd, r, at, targets)
		}
	}
	if err != nil {
		return nil, err
	}
	return a.bindAccessView(cmd.Context(), s, f, at, targets...)
}

func (a *app) bindAccessView(ctx context.Context, s *session, f locationFilter, at time.Time, targets ...string) (*accessView, error) {
	if at.IsZero() && a.batch != "" {
		at = s.v.Manifest.At
	}
	manual, err := s.r.Network(ctx, at)
	if err != nil {
		return nil, err
	}
	if f.scope != "" && !slices.ContainsFunc(manual.Scopes, func(s catalog.Scope) bool { return s.ID == f.scope }) {
		return nil, invalid("找不到网络范围 %q，请用 swtele network scope list 查看", f.scope)
	}
	var batch string
	if s.v.Manifest.ExternalDigest != "" || len(s.v.Manifest.ExternalSources) > 0 {
		batch = s.v.Manifest.Batch
	}
	return &accessView{session: s, manual: manual, batch: batch, options: f, targets: targets}, nil
}
func (a *app) accessSession(cmd *cobra.Command, r *bootstrap.Resources, at time.Time, targets []string) (*session, error) {
	view, sources, err := r.Archive().PathView(cmd.Context(), "", at, targets, false)
	if err != nil {
		return nil, friendly(err)
	}
	sel, err := selectDevices(cmd, nil)
	if err != nil {
		return nil, err
	}
	sp := a.refresh[cmd]
	s := &session{r: r, sources: sources, clk: clock{loc: r.Location}, selected: !sel.flags.Empty() || !sel.positional.Empty()}
	s.setView(view)
	s.selectLedger(sel)
	if s.selected || cmd.Flags().Changed("exclude") {
		s.scopeToSelected()
	}
	gaps := s.missingDevices(sel)
	if len(gaps) > 0 || selectedEvidenceIncomplete(s, sp) {
		a.readErr = errors.Join(a.readErr, errors.New("所选设备的历史证据不完整"))
	}
	if a.json {
		a.freshness = ledgerFreshness(s, s.devs, sp)
		a.freshness.Devices = append(a.freshness.Devices, gaps...)
	}
	return s, nil
}

// external reuses one target-filtered source read across all scopes in the command.
func (v *accessView) external(ctx context.Context, target string, scope overlay.Scope, skew time.Duration) (overlay.Result, error) {
	if v.sources == nil {
		var err error
		v.sources, err = v.r.TargetObservations(ctx, v.v.Manifest, v.targets)
		if err != nil {
			return overlay.Result{}, err
		}
	}
	return v.sources.Locate(target, scope, skew), nil
}
