package bootstrap

import (
	"context"
	"errors"
	"fmt"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/swtele/adapter/sqlite"
	"github.com/gatework/swtele/alert"
)

// AlertSettings controls delivery. Shadow compares decisions without
// reserving messages or changing the active incident history.
type AlertSettings struct {
	Mode      string       `yaml:"mode,omitempty"`
	Reminders alert.Policy `yaml:"reminders,omitempty"`
}

func (c AlertSettings) validate() error {
	switch c.Mode {
	case "", "legacy", "shadow", "active":
	default:
		return errors.New("alerts.mode 仅支持 legacy、shadow、active")
	}
	return c.Reminders.Validate()
}

func (r *Resources) loadPriority(ctx context.Context, path string) error {
	if path == "" {
		return nil
	}
	body, _, err := nboot.ReadFile(ctx, path, false)
	if err != nil {
		return fmt.Errorf("priority: %w", err)
	}
	if err := nboot.DecodeYAML(body, &r.Priority); err != nil {
		return fmt.Errorf("priority: %w", err)
	}
	return r.Priority.Validate()
}

// AlertStore combines the state machine with the read-only batch archive.
type AlertStore interface {
	alert.Store
	Decisions(ctx context.Context, batch string) (alert.Decisions, error)
}

func (r *Resources) alertStore() AlertStore {
	return sqlite.Alerts{Root: r.database()}
}

// EnvironmentName qualifies incident identities across named environments.
func (r *Resources) EnvironmentName() string {
	return r.boot.EnvironmentName(r.Environment)
}
