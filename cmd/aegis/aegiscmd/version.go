package aegiscmd

import (
	"flag"
	"fmt"
	"io"
)

// Build metadata, from Main's Build (cmd/aegis sets it at release time via -ldflags).
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func runVersion(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("aegis version", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("version: unexpected arguments: %v", fs.Args())
	}
	_, err := fmt.Fprintf(stdout, "aegis %s (commit %s, built %s)\n", version, commit, date)
	return err
}
