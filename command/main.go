// Package command provides the shared process entry point for swtele.
package command

import (
	"context"
	"os"

	"github.com/spf13/cobra"

	ncboot "github.com/gatework/net-connector/bootstrap"

	nboot "github.com/gatework/netops/v2/bootstrap"

	ncli "github.com/gatework/netops/v2/cli"

	"github.com/gatework/swtele/internal/cli"
)

// Main runs one swtele invocation.
func Main(args []string) int {
	return mainArgs(args, false)
}

// MainSuite runs the same read and collection commands behind netops swtele.
func MainSuite(args []string) int {
	return mainArgs(args, true)
}

func mainArgs(args []string, suite bool) int {
	return ncli.RunAppProcessArgs("swtele", args, Commands, nil, func(ctx context.Context) int {
		return run(ctx, args, suite)
	})
}

func run(ctx context.Context, args []string, suite bool) int {
	home, _ := os.UserHomeDir()
	env := cli.Env{Suite: suite, Stdout: os.Stdout, Stderr: os.Stderr, Environ: nboot.Environ(os.Environ()), Home: home}
	if foregroundCollection(args, env.Environ) {
		// Resolve the worker count after Cobra and environment settings agree.
		env.CollectionLimits = ncboot.LocalCollection
	} else if ncli.ProcessOptions(cli.OperatorCommands, args).Command == "watch" {
		var limits ncboot.ServiceLimits
		env.WatchLimits = limits.Local
	} else {
		var limits ncboot.ServiceLimits
		limited, err := limits.Local(ctx)
		if err != nil {
			return ncli.ExitCode(err)
		}
		ctx = limited
	}
	return cli.Run(ctx, args, env)
}

func foregroundCollection(args []string, env map[string]string) bool {
	return env["GATEWORK_SERVICE_LIMITS"] != "1" && ncli.ProcessOptions(cli.OperatorCommands, args).Command == "collect"
}

// Commands exposes a fresh tree for offline discovery without starting the application.
func Commands() *cobra.Command { return cli.OperatorCommands() }
