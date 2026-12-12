// Command parity checks that what Aegis can do in its engine, config and Control API is also
// reachable in the console (ui/src), so a feature never ships with a missing or stale control.
//
// It compares the Go registries (policy presets, feed presets, trap presets, the editable top-level
// config sections and the /api/v1 routes) with the console source, and flags console code that
// writes to profiles.default (sites can use any profile). Something that is deliberately YAML-only
// or CLI-only goes in allowlist.json with a one-line reason.
//
// Run from the repository root: go run ./tests/parity (or make parity-check).
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
)

func main() {
	root := flag.String("root", ".", "repository root")
	flag.Parse()
	if err := run(*root, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "parity-check:", err)
		os.Exit(1)
	}
}

// run prints the parity table to out and returns an error when something is missing without an
// allowlist reason.
func run(root string, out io.Writer) error {
	rep, err := check(root)
	if err != nil {
		return err
	}
	rep.print(out)
	return rep.failure()
}
