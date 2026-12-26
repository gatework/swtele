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
	"github.com/gatework/swtele/internal/workflow"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/overlay"
)

// PathView reads one publication. Indexed address queries retain the topology,
// routes and full port cardinalities, plus wired addresses for the frozen APs.
func (a ArchiveReader) PathView(ctx context.Context, batch string, at time.Time, targets []string, detail bool) (*workflow.View, AddressObservations, error) {
	points, err := a.points(ctx)
	if err != nil {
		return nil, nil, err
	}
	if batch == "" {
		sortByTime(points)
	}
	index := publicationIndex(points, batch, at)
	if index < 0 {
		return nil, nil, ledger.ErrNoBatch
	}
	p := points[index]
	if !p.Detail {
		return nil, nil, fmt.Errorf("%w: batch detail expired: %s", ledger.ErrNoBatch, p.ID)
	}
	if detail {
		v, err := a.pathDetail(ctx, p, points[:index])
		return v, nil, err
	}
	if !p.indexed || len(targets) == 0 || slices.ContainsFunc(targets, nonAddressTarget) {
		v, err := a.view(ctx, p)
		return v, nil, err
	}
	m, err := a.r.PublicationManifest(ctx, p.ID)
	if err != nil {
		return nil, nil, err
	}
	sources, err := a.r.TargetObservations(ctx, m, targets)
	if err != nil {
		return nil, nil, err
	}
	all := pathAddresses(sources, targets, m.ObservationSkew)
	view, err := a.r.AddressView(ctx, m, all)
	if errors.Is(err, ledger.ErrNoBatch) && p.file {
		v, err := a.view(ctx, p)
		return v, sources, err
	}
	if err != nil {
		return nil, nil, err
	}
	return view, sources, nil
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

// A device identity or other non-address endpoint needs the complete publication.
func nonAddressTarget(target string) bool {
	if _, err := netip.ParseAddr(target); err == nil {
		return false
	}
	mac, err := swtele.ParseMAC(target)
	return err != nil || mac.IsZero() || mac.Multicast()
}

func pathAddresses(sources AddressObservations, targets []string, skew time.Duration) []string {
	all := slices.Clone(targets)
	for _, target := range targets {
		found := sources.Locate(target, overlay.Scope{}, skew)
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
	return slices.Compact(all)
}
