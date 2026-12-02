package bootstrap

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	nsnap "github.com/gatework/netops/store/snapshot"

	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
)

// BuildLedger decodes immutable evidence using the identities admitted at import.
func (r *Resources) BuildLedger(ctx context.Context, id, configID string, sel device.Selector) (workflow.ImportResult, error) {
	set, err := r.openSet(ctx, id, "runtime")
	if err != nil {
		return workflow.ImportResult{}, err
	}
	source, err := Source(set.RuntimeDir())
	if err != nil {
		return workflow.ImportResult{}, err
	}
	runtime := &runtimeSet{Source: source, members: map[netip.Addr]nsnap.Member{}}
	var identities []device.Device
	for _, m := range set.Manifest.Members {
		runtime.members[m.Device.Mgmt] = m
		identities = append(identities, m.Device)
	}
	inv, report := device.New(identities)
	if len(report.Rejected) > 0 {
		return workflow.ImportResult{}, fmt.Errorf("snapshot %s: invalid device identities: %v", id, report.Rejected)
	}
	var cfg workflow.Configs
	if configID != "" {
		configs, err := r.openSet(ctx, configID, "configuration")
		if err != nil {
			return workflow.ImportResult{}, err
		}
		dir, err := Configs(ctx, configs.ConfigDir())
		if err != nil {
			return workflow.ImportResult{}, err
		}
		overlay := &configSet{dir: dir, runtime: inv, members: map[netip.Addr]nsnap.Member{}}
		for _, m := range configs.Manifest.Members {
			overlay.members[m.Device.Mgmt] = m
		}
		cfg = overlay
	}
	app := *r.App
	app.Inventory = inv
	return app.Build(ctx, runtime, cfg, sel, ledger.Manifest{SnapshotID: id, ConfigSnapshotID: configID})
}

func (r *Resources) openSet(ctx context.Context, id, kind string) (*nsnap.Set, error) {
	set, err := nsnap.OpenSet(ctx, r.Environment.CacheDir, id)
	if err != nil {
		return nil, err
	}
	if set.Manifest.Environment != r.Environment.Name || set.Manifest.Kind != kind {
		return nil, fmt.Errorf("快照 %s 属于 %s/%s，此处需要 %s/%s", id, set.Manifest.Environment, set.Manifest.Kind, r.Environment.Name, kind)
	}
	return set, nil
}

type runtimeSet struct {
	workflow.Source
	members map[netip.Addr]nsnap.Member
}

func (s *runtimeSet) Hosts(context.Context) ([]netip.Addr, error) {
	hosts := make([]netip.Addr, 0, len(s.members))
	for h := range s.members {
		hosts = append(hosts, h)
	}
	slices.SortFunc(hosts, netip.Addr.Compare)
	return hosts, nil
}

func (s *runtimeSet) Load(ctx context.Context, h netip.Addr) (capture.Capture, error) {
	m := s.members[h]
	if m.Status != "available" && m.Status != "partial" {
		return capture.Capture{}, fmt.Errorf("snapshot: %s: %s", h, m.Status)
	}
	c, err := s.Source.Load(ctx, h)
	if err != nil {
		return capture.Capture{}, err
	}
	if err := m.VerifyCapture(c); err != nil {
		return capture.Capture{}, fmt.Errorf("snapshot: %s: %w", h, err)
	}
	return c, nil
}

type configSet struct {
	dir     workflow.Configs
	runtime *device.Inventory
	members map[netip.Addr]nsnap.Member
}

func (s *configSet) TimeBasis(h netip.Addr) string { return s.members[h].TimeBasis }

func (s *configSet) Config(ctx context.Context, h netip.Addr) (string, time.Time, bool, error) {
	m, ok := s.members[h]
	id, _ := s.runtime.ByAddr(h)
	if !ok || m.Status != "available" || !ledger.SameMember(m.Device, id) {
		return "", time.Time{}, false, fmt.Errorf("snapshot: missing or conflicting configuration for %s", h)
	}
	body, _, ok, err := s.dir.Config(ctx, h)
	if err != nil {
		return "", time.Time{}, false, err
	}
	if !ok || evidence.DigestString(body) != m.Digest {
		return "", time.Time{}, false, nsnap.ErrCorrupt
	}
	// The canonical export is a copy. The content-addressed manifest retains the source time.
	return body, m.ObservedAt, true, nil
}
