package alert

import (
	"fmt"
	"strings"
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/priority"
)

const (
	// MaxSilence is the maximum duration of a maintenance window.
	MaxSilence = 7 * 24 * time.Hour
	// MaxCriticalSilence is the maximum duration that may cover P0.
	MaxCriticalSilence = 24 * time.Hour
)

// Validate checks the requested scope and time bounds. Longer or broad
// windows can match lower priorities but never silence a critical port.
func (s Silence) Validate() error {
	switch {
	case strings.TrimSpace(s.Device) == "" && strings.TrimSpace(s.Site) == "" && strings.TrimSpace(s.Role) == "" && strings.TrimSpace(s.Key) == "":
		return fmt.Errorf("%w: specify a device, site, role or issue", ErrInvalid)
	case strings.TrimSpace(s.Rule) == "" || strings.ContainsAny(s.Rule, " *?[]\t\n\r"):
		return fmt.Errorf("%w: specify an exact rule", ErrInvalid)
	case strings.TrimSpace(s.Reason) == "" || strings.TrimSpace(s.Actor) == "":
		return fmt.Errorf("%w: silence requires a reason and actor", ErrInvalid)
	case s.Start.IsZero() || s.End.IsZero() || !s.End.After(s.Start) || s.End.Sub(s.Start) > MaxSilence:
		return fmt.Errorf("%w: silence must have a positive duration of at most 7 days", ErrInvalid)
	}
	return nil
}

// Active tests the half-open maintenance window at the decision clock.
func (s Silence) Active(at time.Time) bool {
	return !at.Before(s.CreatedAt) && !at.Before(s.Start) && at.Before(s.End) && (s.CanceledAt.IsZero() || at.Before(s.CanceledAt))
}

// Matches requires exact object identity, not a rule prefix or wildcard.
func (s Silence) Matches(issue Issue, at time.Time) bool {
	if !s.Active(at) || s.Rule != issue.Rule || s.Validate() != nil {
		return false
	}
	precise := s.Key != "" || !issue.SubObject && s.Device != "" && (issue.Port == "" || s.Port != "")
	if issue.Priority == priority.P0 && (!precise || s.End.Sub(s.Start) > MaxCriticalSilence) {
		return false
	}
	return (s.Device == "" || s.Device == issue.Device || s.Device == issue.Mgmt) &&
		(s.Generation == "" || s.Generation == issue.Generation) &&
		(s.Port == "" || issue.Port != "" && swtele.InterfaceKey(s.Port) == swtele.InterfaceKey(issue.Port)) &&
		(s.Site == "" || s.Site == issue.Site) && (s.Role == "" || s.Role == issue.Role) &&
		(s.Key == "" || s.Key == issue.Key)
}

// MutedBy returns the active silence ID, if any. Once the incident escalates,
// an existing mute cannot take effect again on the next unchanged sample.
func (r Record) MutedBy(silences []Silence, at time.Time) string {
	return r.MutedDuring(silences, at, at)
}

// MutedDuring also catches a maintenance window that began and ended while
// delivery was offline. Reconnecting must not flush stale, muted attempts.
func (r Record) MutedDuring(silences []Silence, from, until time.Time) string {
	for _, s := range silences {
		if !r.EscalatedAt.IsZero() && !s.CreatedAt.After(r.EscalatedAt) && !s.Start.After(r.EscalatedAt) {
			continue
		}
		at := from
		if s.Start.After(at) {
			at = s.Start
		}
		if s.CreatedAt.After(at) {
			at = s.CreatedAt
		}
		if !at.After(until) && s.Matches(r.Issue, at) {
			return s.ID
		}
	}
	return ""
}
