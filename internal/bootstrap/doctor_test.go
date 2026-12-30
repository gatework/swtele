package bootstrap

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/gatework/swtele/adapter/sqlite"
	"github.com/gatework/swtele/internal/workflow"
)

type rotatedDoctorLedger struct {
	workflow.Ledgers
}

func (rotatedDoctorLedger) Latest(context.Context) (string, error) {
	return "next", nil
}

func TestDoctorRejectsRetentionAcrossPublication(t *testing.T) {
	t.Parallel()
	f := newOnlineFixture(t)
	f.app.Ledgers = rotatedDoctorLedger{f.app.Ledgers}
	r := Resources{App: f.app, Data: t.TempDir()}
	doc, err := r.Doctor(t.Context(), time.Now(), time.Hour, 30)
	if !errors.Is(err, sqlite.ErrGenerationChanged) || doc.Alerts.Retention != nil {
		t.Fatalf("expected invalidated preview, got %+v, %v", doc, err)
	}
}
