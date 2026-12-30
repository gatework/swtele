package bootstrap

import (
	"context"
	"fmt"
	"net/netip"
	"slices"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/config"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/failure"
	nsnap "github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/snapshot"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
)

// BuildLedger decodes immutable evidence using the identities admitted at import.
func (r *Resources) BuildLedger(ctx context.Context, id, configID, forwardingFile string, sel device.Selector) (workflow.ImportResult, error) {
	set, err := r.openSet(ctx, id, "runtime")
	if err != nil {
		return workflow.ImportResult{}, err
	}
	runtime := &runtimeSet{set: set, forwardingFile: forwardingFile}
	var identities []device.Device
	for _, m := range set.Manifest.Members {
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
		overlay := &configSet{set: configs, members: map[netip.Addr]nsnap.Member{}}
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
	set, err := nsnap.OpenSetAt(ctx, r.Environment.Storage().Snapshots, id)
	if err != nil {
		return nil, err
	}
	if set.Manifest.Environment != r.Environment.Name || set.Manifest.Kind != kind {
		return nil, fmt.Errorf("快照 %s 属于 %s/%s，此处需要 %s/%s", id, set.Manifest.Environment, set.Manifest.Kind, r.Environment.Name, kind)
	}
	return set, nil
}

type runtimeSet struct {
	set            *nsnap.Set
	forwardingFile string
}

func (s *runtimeSet) Forwarding(ctx context.Context) (map[netip.Addr][]swtele.ForwardingTable, error) {
	if s.forwardingFile == "" {
		return map[netip.Addr][]swtele.ForwardingTable{}, nil
	}
	return snapshot.ReadForwarding(ctx, s.forwardingFile)
}

func (s *runtimeSet) Name() string { return s.set.RuntimeDir() }
func (s *runtimeSet) Hosts(ctx context.Context) ([]netip.Addr, error) {
	hosts := make([]netip.Addr, 0, len(s.set.Manifest.Members))
	for _, m := range s.set.Manifest.Members {
		hosts = append(hosts, m.Device.Mgmt)
	}
	slices.SortFunc(hosts, netip.Addr.Compare)
	return hosts, ctx.Err()
}
func (s *runtimeSet) Load(ctx context.Context, h netip.Addr) (capture.Capture, error) {
	return s.set.ReadCommands(ctx, h, nil)
}

type configSet struct {
	set     *nsnap.Set
	members map[netip.Addr]nsnap.Member
}

func (s *configSet) ConfigFor(ctx context.Context, id device.Device) (config.Backup, string, error) {
	m, ok := s.members[id.Mgmt]
	if !ok {
		return config.Backup{}, "", failure.New(failure.CodeIncomplete, "configuration snapshot")
	}
	if !ledger.SameMember(m.Device, id) || m.Identity == cache.IdentityMismatch || m.Status == "identity_conflict" {
		return config.Backup{}, "", failure.New(failure.CodeDrifted, "configuration snapshot")
	}
	if m.Status != "available" || m.Source == cache.SourceFallback || m.Source != "" && !m.Source.Available() {
		return config.Backup{}, "", failure.New(failure.CodeIncomplete, "configuration snapshot")
	}
	body, _, err := s.set.ReadConfig(ctx, id.Mgmt)
	if err != nil {
		return config.Backup{}, "", err
	}
	return config.Backup{Device: swtele.ObservationKey(m.Device), Source: ledger.ConfigSourceSnapshot, Text: body, At: m.ObservedAt}, m.TimeBasis, nil
}
