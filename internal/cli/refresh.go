package cli

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/term"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/bootstrap"
	"github.com/gatework/swtele/internal/workflow"
)

// refreshSpec binds a query to the dimensions it consumes.
type refreshSpec struct {
	dims    []evidence.Dimension
	on      bool
	maxAge  time.Duration
	verbose bool
	configs string
}

// Dimension sets of the analyses.
var (
	dimsAll      []evidence.Dimension // every dimension of the profile
	dimsPorts    = []evidence.Dimension{swtele.DimInterfaces, swtele.DimCounters, swtele.DimRates, swtele.DimOptics, swtele.DimNeighbors, swtele.DimMAC, swtele.DimAggregates}
	dimsErrors   = []evidence.Dimension{swtele.DimInterfaces, swtele.DimCounters, swtele.DimRates}
	dimsOptics   = []evidence.Dimension{swtele.DimInterfaces, swtele.DimOptics, swtele.DimOpticsInv}
	dimsTopology = []evidence.Dimension{swtele.DimInterfaces, swtele.DimNeighbors, swtele.DimAggregates, swtele.DimStack}
	dimsLocate   = []evidence.Dimension{swtele.DimInterfaces, swtele.DimNeighbors, swtele.DimAggregates, swtele.DimARP, swtele.DimMAC, swtele.DimAddresses}
	dimsFlap     = []evidence.Dimension{swtele.DimInterfaces, swtele.DimFlap, swtele.DimLogs}
	dimsHealth   = []evidence.Dimension{swtele.DimSystem, swtele.DimCPU, swtele.DimMemory, swtele.DimEnvironment, swtele.DimStack, swtele.DimMAD, swtele.DimAggregates, swtele.DimOSPF, swtele.DimBGP, swtele.DimSTP}
)

// refreshable binds the shared acquisition contract only to commands backed by observations.
func (a *app) refreshable(cmd *cobra.Command, dims []evidence.Dimension) *cobra.Command {
	sp := &refreshSpec{dims: dims}
	f := cmd.Flags()
	ncli.CollectionFlags(f, &sp.on, &sp.maxAge)
	f.StringArray("select", nil, "包含匹配设备，可重复")
	f.StringVar(&a.snapshot, "snapshot", "", "只读分析指定快照目录")
	f.BoolVar(&sp.verbose, "verbose", false, flagRefreshVerbose)
	if a.refresh == nil {
		a.refresh = map[*cobra.Command]*refreshSpec{}
	}
	a.refresh[cmd] = sp
	return cmd
}

// acquire uses only the inventory selection. Related topology devices can never expand it.
func (a *app) acquire(cmd *cobra.Command, s *session, sp *refreshSpec, sel device.Selector) (*workflow.View, error) {
	if s.r.App.Refresher == nil {
		return nil, invalid("采集需要 inventory 设备清单和设备凭据")
	}
	ids, err := s.r.App.Refresher.Targets(sel, s.v.Ledger)
	if err != nil {
		return nil, err
	}
	if cmd.Name() == "device" && !a.json && len(ids) > 5 {
		return nil, invalid("选择器匹配 %d 台设备；设备 360 一次最多显示 5 台，列表请用 swtele devices", len(ids))
	}
	targets := make([]*swtele.Device, 0, len(ids))
	for _, id := range ids {
		d := s.v.Ledger.Device(id.Mgmt.String())
		if d == nil {
			d = swtele.New(id, time.Time{})
		}
		targets = append(targets, d)
	}
	if len(targets) == 0 {
		return nil, a.noCollectionTargets()
	}
	cfg, _, err := a.configs(cmd.Context(), s.r, sp.configs)
	if err != nil {
		return nil, err
	}
	req := workflow.RefreshRequest{Devices: targets, Dims: sp.dims, MaxAge: sp.maxAge, Configs: cfg, Inventory: true}
	quiet := a.quiet || a.json
	events, finish := a.collectionProgress(cmd, quiet)
	req.Events = events
	res, v, err := s.r.App.Refresh(cmd.Context(), s.v, req)
	finish()
	a.evidence = &res
	a.incomplete = len(res.Failed) > 0 || len(res.Partial) > 0
	switch {
	case cmd.Context().Err() != nil:
		return nil, cmd.Context().Err()
	case errors.Is(err, bootstrap.ErrNoCredentials):
		return nil, invalid("缺少设备凭据：%w", err)
	case err != nil && len(res.Current) > 0:
		a.incomplete = true
		fmt.Fprintf(cmd.ErrOrStderr(), "采集未完成，已获得的观测仍可用于分析：%s\n", term.SingleLine(err.Error()))
		if res.Batch == "" && len(res.Refreshed) > 0 {
			v = s.v.Transient(res.Current)
		}
	case err != nil:
		if a.json {
			if writeErr := a.invocation.WriteResult(nil, &res); writeErr != nil {
				return nil, writeErr
			}
		}
		return nil, fmt.Errorf("采集失败：%w", err)
	}
	refreshNote(cmd.ErrOrStderr(), res, quiet, sp.verbose)
	inventory := ids
	if !sel.Empty() {
		inventory, err = s.r.App.Refresher.Targets(device.Selector{}, nil)
		if err != nil {
			return nil, err
		}
	}
	return v.ForDevices(res.Current, inventory), nil
}

func (a *app) noCollectionTargets() error {
	a.incomplete = true
	a.evidence = &workflow.RefreshResult{}
	if a.json {
		if err := a.invocation.WriteResult([]device.Device{}, a.evidence); err != nil {
			return err
		}
	}
	return errors.New("设备清单没有匹配的采集目标")
}

// refreshNote identifies the acquisition result and any missing observations.
func refreshNote(w io.Writer, res workflow.RefreshResult, quiet, verbose bool) {
	if !quiet && res.Batch != "" {
		line := fmt.Sprintf(msgRefreshBatch, len(res.Refreshed), term.SingleLine(res.Batch))
		if len(res.Fresh) > 0 {
			line += fmt.Sprintf(msgRefreshReused, len(res.Fresh))
		}
		fmt.Fprintln(w, line)
		if verbose && len(res.Refreshed) > 0 {
			fmt.Fprintf(w, msgRefreshTargets, term.SingleLine(strings.Join(res.Refreshed, "、")))
		}
	}
	if !quiet && res.Batch == "" && len(res.Fresh) > 0 {
		fmt.Fprintf(w, "复用有效期内的观测 %d 台\n", len(res.Fresh))
	}
	if len(res.Partial) > 0 && !quiet {
		fmt.Fprintf(w, "本次证据不完整 %d 台\n", len(res.Partial))
	}
	if len(res.Failed) > 0 {
		fmt.Fprintf(w, msgRefreshFailed, len(res.Failed), term.SingleLine(strings.Join(res.Failed, "、")))
	}
}
