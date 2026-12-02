package bootstrap

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/sqlite"
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/overlay"
	"github.com/gatework/swtele/topology"
)

// PathView reads one publication. Indexed address queries retain the topology,
// routes and full port cardinalities, plus wired addresses for the frozen APs.
func (a ArchiveReader) PathView(ctx context.Context, batch string, at time.Time, targets []string, detail bool) (*workflow.View, error) {
	points, err := a.points(ctx)
	if err != nil {
		return nil, err
	}
	index := publicationIndex(points, batch, at)
	if index < 0 {
		return nil, ledger.ErrNoBatch
	}
	p := points[index]
	if !p.Detail {
		return nil, fmt.Errorf("%w: batch detail expired: %s", ledger.ErrNoBatch, p.ID)
	}
	if detail {
		return a.pathDetail(ctx, p, points[:index])
	}
	if !p.indexed || len(targets) == 0 {
		return a.view(ctx, p)
	}
	m, err := sqlite.LoadBatchManifest(ctx, a.r.Data, p.BatchPoint)
	if err != nil {
		return nil, err
	}
	all, err := a.r.pathAddresses(ctx, m, targets)
	if err != nil {
		return nil, err
	}
	if len(all) == 0 {
		return a.view(ctx, p)
	}
	l, m, err := sqlite.LoadAddressBatch(ctx, a.r.Data, p.BatchPoint, all)
	if errors.Is(err, ledger.ErrNoBatch) && p.file {
		return a.view(ctx, p)
	}
	if err != nil {
		return nil, err
	}
	return &workflow.View{Ledger: l, Manifest: m, Graph: topology.Build(l)}, nil
}

func publicationIndex(points []archivePoint, batch string, at time.Time) int {
	for i, p := range slices.Backward(points) {
		if (batch == "" || batch == p.ID) && (at.IsZero() || !p.At.After(at)) {
			return i
		}
	}
	return -1
}

func (a ArchiveReader) pathDetail(ctx context.Context, p archivePoint, prior []archivePoint) (*workflow.View, error) {
	v, err := a.view(ctx, p)
	if err != nil {
		return nil, err
	}
	i := publicationIndex(prior, cmp.Or(v.Manifest.Parent, v.Manifest.Previous), time.Time{})
	if i < 0 || !prior[i].Detail {
		return v, nil
	}
	prev, err := a.view(ctx, prior[i])
	if err != nil {
		return nil, err
	}
	return v.WithPrevious(prev), nil
}

func (r *Resources) pathAddresses(ctx context.Context, m ledger.Manifest, targets []string) ([]string, error) {
	all := slices.Clone(targets)
	for _, target := range targets {
		var found overlay.Result
		var err error
		if ip, e := netip.ParseAddr(target); e == nil {
			if m.ExternalDigest != "" || len(m.ExternalSources) > 0 {
				found, err = r.FindObservation(ctx, m, ip.Unmap(), overlay.Scope{}, m.ObservationSkew)
			}
		} else if mac, e := swtele.ParseMAC(target); e == nil && !mac.IsZero() && !mac.Multicast() {
			if m.ExternalDigest != "" || len(m.ExternalSources) > 0 {
				found, err = r.FindMACObservation(ctx, m, mac, overlay.Scope{}, m.ObservationSkew)
			}
		} else {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		for _, match := range found.Matches {
			all = append(all, match.MAC)
			for _, ap := range match.APs {
				if ap.MAC != "" {
					all = append(all, ap.MAC)
				}
				if ap.IP.IsValid() {
					all = append(all, ap.IP.Unmap().String())
				}
			}
		}
	}
	slices.Sort(all)
	return slices.Compact(all), nil
}
