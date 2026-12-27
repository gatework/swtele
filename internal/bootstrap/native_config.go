package bootstrap

import (
	"cmp"
	"context"
	"path/filepath"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/config"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store/archive"
	"github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/swtele"
)

type nativeConfigArchive struct {
	dir   string
	store *archive.Archive
}

func openNativeConfigArchive(dir string) (*nativeConfigArchive, error) {
	a, err := archive.Open(dir)
	if err != nil {
		return nil, err
	}
	return &nativeConfigArchive{dir: dir, store: a}, nil
}

func (a *nativeConfigArchive) text(ctx context.Context, b swtele.ConfigurationBackup) (string, error) {
	text, err := a.store.Get(ctx, config.Version{Digest: b.Digest, Bytes: b.Bytes})
	if err != nil {
		return "", err
	}
	if b.Bytes <= 0 || len(text) != b.Bytes {
		return "", failure.New(failure.CodeStorage, "configuration length mismatch")
	}
	return text, nil
}

// Preserve the verified configuration text by content and its exact ordered
// procedural evidence (including both PAN-OS candidate checks) independently.
func (a *nativeConfigArchive) save(ctx context.Context, state *nativeDevice, text string, raw capture.Capture, err error, source cache.Source) (string, error) {
	key := raw.DeviceKey
	state.configCommands = make([]cache.CommandReceipt, 0, len(raw.Outputs))
	for _, o := range raw.Outputs {
		state.configCommands = append(state.configCommands, cache.CommandReceipt{CollectionID: o.CollectionID, Identity: o.Identity, Command: o.Command, Source: source, ObservedAt: o.RecordedAt, Digest: o.Digest(), Failure: o.Failure})
	}
	if err != nil {
		return "", err
	}
	if len(raw.Outputs) != len(state.profile.config) || text == "" {
		return "", failure.New(failure.CodeIncomplete, "configuration")
	}
	now := time.Now()
	for i, o := range raw.Outputs {
		if o.Identity == cache.IdentityMismatch {
			return "", failure.New(failure.CodeDrifted, "configuration identity")
		}
		if !o.OK() || o.Command != state.profile.config[i] || o.RecordedAt.IsZero() || o.RecordedAt.After(now) {
			return "", failure.New(failure.CodeIncomplete, "configuration procedure")
		}
	}
	at := raw.RecordedAt().UTC()
	procedure := procedureDigest(raw)
	wire, err := snapshot.Open(filepath.Join(a.dir, "procedures", string(procedure)))
	if err == nil {
		err = wire.Save(ctx, raw)
	}
	if err != nil {
		return "", failure.Wrap(failure.CodeStorage, "archive configuration evidence", err)
	}
	doc, err := a.store.Put(ctx, config.Backup{Device: key, Text: text, At: at, Normalized: evidence.DigestString(text), Source: "swtele.collect"})
	if err != nil {
		return "", failure.Wrap(failure.CodeStorage, "archive configuration", err)
	}
	state.backup.Backup = &swtele.ConfigurationBackup{DeviceKey: key, Digest: doc.Version.Digest, Bytes: doc.Version.Bytes, At: at, Procedure: procedure}
	return text, nil
}

func (s *nativeDevice) configReceipt() cache.DimensionReceipt {
	commands := s.configCommands
	if len(commands) == 0 {
		for _, cmd := range s.profile.config {
			commands = append(commands, cache.CommandReceipt{Command: cmd, Source: cache.SourceUnavailable, Failure: s.backup.Failure})
		}
	}
	rc := cache.SummarizeCommands(swtele.DimConfigBackup, commands)
	if s.backup.Backup == nil {
		rc.Status = evidence.StatusFailed
	}
	return rc
}

func procedureDigest(raw capture.Capture) evidence.Digest {
	h := evidence.NewHasher("swtele.configuration-procedure.v2").String("key", raw.DeviceKey)
	for _, o := range raw.Outputs {
		prompt := cmp.Or(o.Prompt, raw.Prompt)
		before, after := prompt, prompt
		if o.RecordedPrompts != nil {
			before, after = o.RecordedPrompts.Before, o.RecordedPrompts.After
		}
		h.String("command", o.Command).String("collection", o.CollectionID).String("identity", string(o.Identity)).String("sha256", string(o.Digest())).String("at", o.RecordedAt.UTC().Format(time.RFC3339Nano)).Int("duration_ms", o.Duration.Milliseconds()).String("before", before).String("after", after)
	}
	return h.Sum()
}
