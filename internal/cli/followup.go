package cli

import (
	"fmt"
	"slices"

	"github.com/spf13/cobra"

	"github.com/gatework/swtele"
)

// Suggest a read-only drill-down from the exact publication that was just
// displayed. Never carry --live or --collect across an operator's next step.
func (a *app) followUp(cmd *cobra.Command, s *session, err error, args ...string) error {
	if err != nil || a.quiet || a.json || s.runtime || s.v.Ledger.Batch == "" {
		return err
	}
	format, _ := cmd.Flags().GetString("format")
	if format != "" && format != "table" && format != "text" {
		return nil
	}
	if len(args) == 0 {
		args = append([]string{"risk", "--triage", "--explain"}, cmd.Flags().Args()...)
	}
	fmt.Fprintln(a.out(), "继续排查 →", a.diagnosticCommand(cmd, s.v.Ledger.Batch, args...))
	return nil
}

func (a *app) endpointFollowUp(cmd *cobra.Command, s *session, err error, targets ...string) error {
	if len(targets) == 0 || len(targets) > 2 {
		return err
	}
	for _, name := range []string{"src-scope", "src-vrf", "dst-scope", "dst-vrf", "at", "fabric", "vni"} {
		if cmd.Flags().Changed(name) {
			return err
		}
	}
	args := []string{"diag", targets[0]}
	if len(targets) == 2 {
		args = append(args, "--to", targets[1])
	}
	for _, name := range []string{"site", "scope", "vlan", "vrf"} {
		if cmd.Flags().Changed(name) {
			args = append(args, "--"+name, cmd.Flags().Lookup(name).Value.String())
		}
	}
	return a.followUp(cmd, s, err, args...)
}

func (a *app) portFollowUp(cmd *cobra.Command, s *session, err error, host, port string) error {
	args := []string{"diag", "--device", host, "--port", port}
	if slices.Contains([]string{"errors", "optics"}, cmd.Name()) {
		args = append(args, "--symptom", "loss")
	}
	return a.followUp(cmd, s, err, args...)
}

// A filtered diagnosis can carry selectors that a fleet-wide impact query
// cannot represent. Preserve explicit scope boundaries in that case.
func (a *app) maintenanceFollowUp(cmd *cobra.Command, s *session, d *swtele.Device, i *swtele.Interface) error {
	host := d.Identity.Mgmt.String()
	if cmd.Flags().Changed("select") || cmd.Flags().Changed("exclude") || !swtele.ValidPortName(i.Name) ||
		i.Kind != swtele.KindPhysical && i.Kind != swtele.KindAggregate {
		return a.portFollowUp(cmd, s, nil, host, i.Name)
	}
	args := []string{"impact", host, "--port", i.Name, "--maintenance", "--device-key", swtele.ObservationKey(d.Identity)}
	if cmd.Flags().Changed("vlan") {
		args = append(args, "--vlan", cmd.Flags().Lookup("vlan").Value.String())
	}
	return a.followUp(cmd, s, nil, args...)
}
