package bootstrap

import (
	"context"
	"errors"
	"time"

	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/swtele/ledger"
)

// Collection holds move from a transaction identity to a ledger identity.
// Acquire the new ownership before releasing the old one. If a process stops
// in between, replaying the same publication is safe.
func collectionHolds(m ledger.Manifest, kind, owner string) []environment.Hold {
	if owner == "" {
		return nil
	}
	// An import or replay can reference verified external observations
	// without publishing a native collection of its own.
	var holds []environment.Hold
	if m.CollectionID != "" {
		holds = append(holds, environment.Hold{CollectionID: m.CollectionID, Kind: kind, Owner: owner})
	}
	for _, src := range m.CollectionSources {
		// Only referenced sources whose member identity was verified
		// belong to the projection. An unavailable ID cannot be held.
		if src.CollectionID != "" && len(src.DeviceKeys) > 0 {
			holds = append(holds, environment.Hold{CollectionID: src.CollectionID, Kind: kind, Owner: owner})
		}
	}
	return holds
}

// ProtectPending preserves a committed acquisition when a later ledger
// compare-and-swap or projection fails. Do not dial devices to retry storage.
func ProtectPending(ctx context.Context, path string, m ledger.Manifest) error {
	persist, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	return updateHolds(persist, path, collectionHolds(m, "swtele_pending", m.CollectionID), nil)
}

func (r *Resources) protectPublication(ctx context.Context, m ledger.Manifest) error {
	return updateHolds(ctx, r.database(), collectionHolds(m, "swtele_ledger", m.Batch), collectionHolds(m, "swtele_pending", m.CollectionID))
}

func updateHolds(ctx context.Context, path string, acquire, release []environment.Hold) (err error) {
	if len(acquire)+len(release) == 0 {
		return nil
	}
	name, err := environment.DatabaseName(path)
	if err != nil {
		return err
	}
	db, err := environment.OpenWriter(ctx, path, name)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	if err = db.SetHolds(ctx, acquire, true); err != nil {
		return err
	}
	return db.SetHolds(ctx, release, false)
}
