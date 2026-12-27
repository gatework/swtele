package cli

import (
	"context"

	"github.com/spf13/cobra"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cli/settings"
	"github.com/gatework/swtele/internal/bootstrap"
)

func (a *app) settingsCommand() *cobra.Command {
	env := nboot.Env{App: "swtele", Environ: a.env.Environ, Home: a.env.Home}
	return settings.ResolvedCommand(env, func(_ context.Context, doc nboot.SettingsFile) error {
		return bootstrap.ValidateSettings(doc.Body)
	}, func(cmd *cobra.Command, doc nboot.SettingsFile) (settings.Locations, error) {
		return bootstrap.DescribeSettings(cmd.Context(), env, a.bootSettings(bootstrap.Settings{}), doc)
	})
}
