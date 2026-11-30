// Command swtele builds the runtime ledger of network devices and answers
// operations questions on it: where an endpoint attaches, which links
// lose light or grow errors, which stacks lack split protection.
package main

import (
	"context"
	"os"

	nboot "github.com/gatework/netops/bootstrap"

	ncli "github.com/gatework/netops/cli"

	"github.com/gatework/swtele/internal/cli"
)

func main() {
	os.Exit(ncli.RunProcess(run))
}

func run(ctx context.Context) int {
	home, _ := os.UserHomeDir()
	return cli.Run(ctx, os.Args[1:], cli.Env{Stdout: os.Stdout, Stderr: os.Stderr, Environ: nboot.Environ(os.Environ()), Home: home})
}
