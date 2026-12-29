package bootstrap

import (
	"context"
	"errors"

	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/swtele/ledger"
)

// Collection holds move from a transaction identity to a ledger identity.
// A pending reference protects a committed acquisition across crashes and
// projection conflicts, until ledger ownership replaces it atomically.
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

// PendingHolds includes all verified references in the acquisition commit.
func PendingHolds(id string, m ledger.Manifest) []environment.Hold {
	m.CollectionID = id
	return collectionHolds(m, "swtele_pending", id)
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
	return db.ExchangeHolds(ctx, acquire, release)
}
