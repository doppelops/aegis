// Command aegis is the Aegis proxy. All of it lives in package aegiscmd, so a program that adds
// plugins can be built the same way: import aegiscmd and the plugin packages, and call aegiscmd.Main.
package main

//go:generate go run docgen.go

import (
	"os"

	"github.com/doppelops/aegis/cmd/aegis/aegiscmd"
)

// Build metadata populated at release time via -ldflags.
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func main() {
	os.Exit(aegiscmd.Main(os.Args[1:], aegiscmd.Build{Version: version, Commit: commit, Date: date}))
}
