// Command swtele builds the runtime ledger of network devices and answers
// operations questions on it: where an endpoint attaches, which links
// lose light or grow errors, which stacks lack split protection.
package main

import (
	"os"

	"github.com/gatework/swtele/command"
)

func main() {
	os.Exit(command.Main(os.Args[1:]))
}
