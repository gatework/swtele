package cli

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/event"

	"github.com/gatework/swtele/alert"
	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/priority"
)

// Only watch advances incident state. Passive and live reservations are
// independent so a shadow run cannot eat the first live notification.
func (a *app) watchAlerts(ctx context.Context, s *session, bus *event.Bus, res []workflow.DeviceAssessment, high []assess.Finding) ([]assess.Finding, string, error) {
	r, err := s.review(res)
	if err != nil {
		return nil, "", err
	}
	inputs, now, err := a.decisionInputs(ctx, s)
	if err != nil {
		return nil, "", err
	}
	if err := s.continueLinks(ctx, r, inputs); err != nil {
		return nil, "", err
	}
	cfg := s.r.Config.Alerts
	round := r.Round(inputs, s.v.Ledger.Batch, s.v.Ledger.At, now, cfg.Reminders)
	round.Notify = cfg.Mode == "active"
	round.TrackOnly = !round.Notify
	if round.Notify {
		for _, route := range s.r.Routes {
			round.Routes = append(round.Routes, route.Name)
		}
	}
	records, err := s.r.Alerts.Apply(ctx, round)
	if err != nil {
		return nil, "", fmt.Errorf("记录告警决策：%w", err)
	}
	note := alertSummary(cfg.Mode, records)
	if round.Notify {
		return nil, note, a.deliverAlerts(ctx, s.r, bus)
	}
	// The compatibility route keeps its historical severity gate and payload,
	// with the exact same silence and escalation verdict as the new route.
	muted := map[findingID]bool{}
	for _, x := range records {
		i, ok := r.Index[x.Key]
		if ok && (x.PendingFresh || x.Disposition == alert.Silenced || x.MutedBy(inputs.Silences, now) != "") {
			muted[findingKey(r.Ranked[i].Finding)] = true
		}
	}
	return slices.DeleteFunc(high, func(f assess.Finding) bool { return muted[findingKey(f)] }), note, nil
}

func alertSummary(mode string, records []alert.Record) string {
	counts := map[string]int{}
	for _, x := range records {
		counts[x.Disposition]++
	}
	if mode == "legacy" {
		return fmt.Sprintf("，静默 %d", counts[alert.Silenced])
	}
	title := "影子评估"
	if mode == "active" {
		title = "告警决策"
	}
	return fmt.Sprintf("，%s提醒 %d，摘要 %d，合并 %d，关联 %d，去重 %d，静默 %d", title,
		counts[alert.Notify], counts[alert.Digest], counts[alert.Grouped], counts[alert.Inhibited], counts[alert.Repeat], counts[alert.Silenced])
}

// Each route acknowledges its own leases. Stable IDs allow downstream
// deduplication if a process exits between delivery and acknowledgement.
func (a *app) deliverAlerts(ctx context.Context, r *bootstrap.Resources, bus *event.Bus) error {
	if r.Config.Alerts.Mode != "active" {
		return nil
	}
	const limit = 128
	var excluded []string
	var failures error
	for {
		leases, err := r.Alerts.ClaimExcept(ctx, a.decisionTime(), limit, excluded)
		if err != nil || len(leases) == 0 {
			return errors.Join(failures, err)
		}
		groups := map[string][]alert.Delivery{}
		for _, d := range leases {
			groups[d.Route] = append(groups[d.Route], d)
		}
		for _, name := range slices.Sorted(maps.Keys(groups)) {
			group := groups[name]
			sendErr := publishRoute(ctx, r.Routes, bus, group)
			finishErr := r.Alerts.Finish(ctx, group, sendErr == nil)
			if sendErr != nil || finishErr != nil {
				excluded = append(excluded, name)
				failures = errors.Join(failures, sendErr, finishErr)
			}
		}
		if len(leases) < limit {
			return failures
		}
	}
}

func publishRoute(ctx context.Context, routes []event.Route, bus *event.Bus, leases []alert.Delivery) error {
	if name := leases[0].Route; name != "" {
		i := slices.IndexFunc(routes, func(route event.Route) bool { return route.Name == name })
		if i < 0 {
			return errors.New("待投递的告警路由已移除，请核查通知设置")
		}
		route, err := event.NewBus(routes[i])
		if err != nil {
			return err
		}
		bus = route
	}
	events := make([]event.Event, 0, len(leases))
	for _, d := range leases {
		e, err := alertEvent(d)
		if err != nil {
			return err
		}
		events = append(events, e)
	}
	return bus.Publish(ctx, events...)
}

// Project only routing fields. Do not forward descriptions, evidence,
// operator identities, maintenance reasons or names from the inventory.
func alertEvent(d alert.Delivery) (event.Event, error) {
	var severity assess.Severity
	switch d.Priority {
	case priority.P0:
		severity = assess.SeverityCritical
	case priority.P1:
		severity = assess.SeverityHigh
	case priority.P2:
		severity = assess.SeverityMedium
	case priority.P3, priority.P4:
		return event.Event{}, errors.New("留档问题不能投递")
	}
	fields := event.Fields("issue", d.Key, "priority", string(d.Priority), "technical_severity", d.Severity.String(),
		"state", d.State, "rule", d.Rule, "count", event.Int(d.Count), "ledger_batch", d.Batch)
	e, err := event.New(event.Event{Source: "swtele", Kind: event.KindComplianceViolation, Severity: severity, At: d.At,
		Device: d.Mgmt, Subject: d.Key, Summary: fmt.Sprintf("%s %s %s × %d", d.Priority, transitionText[d.State], d.Rule, d.Count), Fields: fields})
	if err != nil {
		return event.Event{}, fmt.Errorf("构造告警事件：%w", err)
	}
	e.ID = d.ID
	return e, nil
}
