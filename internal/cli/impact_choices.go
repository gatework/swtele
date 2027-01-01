package cli

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/term"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/internal/workflow"
)

// Do not simulate a guessed target. A selection always restarts at the first
// page of the requested analysis, using the original batch and identity.
func (o *atomicOptions) impactChoices(cmd *cobra.Command, a *app, batch string, devices []*swtele.Device) error {
	rows, page := deviceChoices(&o.out, devices)
	scope := workflow.NetworkScope{Batch: batch, Port: workflow.PublicPort(o.port), Gaps: []string{"ambiguous_device"}}
	r := workflow.ExposureReport{NetworkScope: scope, Items: []workflow.Exposure{}}
	for _, d := range rows {
		r.Candidates = append(r.Candidates, workflow.ImpactCandidate{DeviceKey: swtele.ObservationKey(d.Identity), Site: d.Identity.Site})
	}
	if a.outputFormat(o.out.format) == "json" {
		meta := o.metadata(a, batch)
		meta["page"] = page
		return a.invocation.WriteResult(r, meta)
	}
	fmt.Fprintf(a.out(), "匹配 %d 台设备，尚未分析影响。请按站点和管理地址选择。\n", page.Total)
	flags := changedArgs(cmd, "maintenance", "each-member", "detail", "depth", "vlan", "compare", "limit")
	if o.port != "" {
		flags = append([]string{"--port", o.port}, flags...)
	}
	for i, c := range r.Candidates {
		args := []string{cmd.Name(), rows[i].Identity.Mgmt.String(), "--device-key", c.DeviceKey}
		fmt.Fprintf(a.out(), "%s　%s\n", term.SingleLine(cmp.Or(c.Site, "未标站点")), a.diagnosticCommand(cmd, batch, append(args, flags...)...))
	}
	a.moreChoices(cmd, batch, page, append([]string{cmd.Name(), o.target}, flags...))
	return reportedStatus(r.ResultStatus())
}

// Choices are not port observations. Keep the v2 result array empty and
// provide only visible identities from the selected publication as evidence.
type ambiguousPorts []observedPort

func (ambiguousPorts) ResultStatus() string { return "partial" }

func deviceChoices(o *outFlags, devices []*swtele.Device) ([]*swtele.Device, pageMetadata) {
	ordered := slices.Clone(devices)
	slices.SortFunc(ordered, func(a, b *swtele.Device) int {
		return cmp.Or(cmp.Compare(a.Identity.Site, b.Identity.Site), a.Identity.Mgmt.Compare(b.Identity.Mgmt))
	})
	return networkPage(o, ordered)
}

func (a *app) portChoices(cmd *cobra.Command, s *session, o *outFlags, port string, detail bool) error {
	batch := s.v.Ledger.Batch
	visible := *o
	if !o.command.Flags().Changed("limit") {
		visible.limit = 10
	}
	rows, page := deviceChoices(&visible, s.devs)
	if a.outputFormat(o.format) == "json" {
		candidates := make([]map[string]string, 0, len(rows))
		for _, d := range rows {
			candidates = append(candidates, map[string]string{"site": d.Identity.Site, "mgmt": d.Identity.Mgmt.String(), "port": port})
		}
		return a.invocation.WriteResult(ambiguousPorts{}, map[string]any{"batch": batch, "candidates": candidates, "page": page, "gaps": []string{"ambiguous_device"}})
	}
	fmt.Fprintf(a.out(), "匹配 %d 台设备，尚未判断端口状态。请选择站点和管理地址。\n", page.Total)
	flags := changedArgs(cmd, "vlan", "status", "idle", "flapping", "speed-below", "util-above", "rate-above", "mode", "role", "desc", "macs-above", "errors", "growing", "half-duplex", "no-desc", "desc-mismatch", "drift", "kind")
	if detail {
		flags = append([]string{"--detail"}, flags...)
	}
	for _, d := range rows {
		args := append([]string{"port", d.Identity.Mgmt.String(), port}, flags...)
		fmt.Fprintf(a.out(), "%s　%s\n", term.SingleLine(cmp.Or(d.Identity.Site, "未标站点")), a.diagnosticCommand(cmd, batch, args...))
	}
	args := append([]string{"port", cmd.Flags().Arg(0), port}, flags...)
	a.moreChoices(cmd, batch, page, append(args, changedArgs(cmd, "limit")...))
	return reportedStatus("partial")
}

// Only replay flags belonging to the read. Scope, environment and the
// publication are bound by diagnosticCommand, never copied from raw argv.
func changedArgs(cmd *cobra.Command, names ...string) []string {
	var args []string
	for _, key := range names {
		if cmd.Flags().Changed(key) {
			args = append(args, "--"+key+"="+cmd.Flags().Lookup(key).Value.String())
		}
	}
	return args
}

func (a *app) moreChoices(cmd *cobra.Command, batch string, page pageMetadata, args []string) {
	if page.NextOffset > 0 {
		args = append(args, "--offset", strconv.Itoa(page.NextOffset))
		fmt.Fprintln(a.out(), "更多候选", a.diagnosticCommand(cmd, batch, args...))
	}
}
