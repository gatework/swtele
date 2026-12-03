package cli

import (
	"github.com/spf13/cobra"

	nboot "github.com/gatework/netops/bootstrap"
	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/cli/settings"
	"github.com/gatework/swtele/internal/bootstrap"
)

func (a *app) settingsCommand() *cobra.Command {
	env := nboot.Env{App: "swtele", Environ: a.env.Environ, Home: a.env.Home}
	root := settings.Command(env, bootstrap.ValidateSettings)
	if a.env.boundEnvironment == nil {
		return root
	}
	for _, name := range []string{"show", "validate"} {
		cmd, _, _ := root.Find([]string{name})
		run := cmd.RunE
		cmd.RunE = func(cmd *cobra.Command, args []string) error {
			if len(args) != 0 {
				return run(cmd, args)
			}
			current, err := bootstrap.DescribeSettings(cmd.Context(), env, a.bootSettings(bootstrap.Settings{}))
			if err != nil {
				return err
			}
			if name == "validate" {
				return ncli.WriteCommandResult(cmd, map[string]any{"valid": true, "path": current.Path}, nil)
			}
			return ncli.WriteCommandResult(cmd, current, nil)
		}
	}
	return root
}
