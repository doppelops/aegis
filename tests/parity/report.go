package main

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
)

var titles = map[string]string{
	catPolicy:  "Policy presets",
	catFeed:    "Feed presets",
	catTrap:    "Trap presets",
	catConfig:  "Config sections",
	catRoutes:  "Control API routes",
	catProfile: "profiles.default in ui/src",
}

func (rep report) print(out io.Writer) {
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "Category\tTotal\tIn UI\tAllowlisted\tMissing")
	for _, r := range rep.rows {
		_, _ = fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%d\n", titles[r.Category], r.Total, r.InUI, r.Allowed, len(r.Missing))
	}
	_ = tw.Flush()
	for _, r := range rep.rows {
		for _, m := range r.Missing {
			_, _ = fmt.Fprintf(out, "\nMISSING %s: %s\n", titles[r.Category], m)
			_, _ = fmt.Fprintf(out, "  %s\n", fixHint(r.Category, m))
		}
		for _, m := range r.NoReason {
			_, _ = fmt.Fprintf(out, "\nNO REASON %s: %s (give the allowlist entry a one-line reason)\n", titles[r.Category], m)
		}
		for _, m := range r.Unneeded {
			_, _ = fmt.Fprintf(out, "\nnote: tests/parity/allowlist.json %s: %s; remove the entry\n", r.Category, m)
		}
	}
}

func fixHint(cat, item string) string {
	if cat == catProfile {
		return "write to the profile the site uses (see PoliciesPage.tsx), not profiles.default; or add the file to " + cat + " in tests/parity/allowlist.json with a reason"
	}
	return fmt.Sprintf("add a control for it in ui/src, or add %q to %q in tests/parity/allowlist.json with a one-line reason", item, cat)
}

// failure is non-nil when something is missing or an allowlist entry has no reason.
func (rep report) failure() error {
	var bad []string
	for _, r := range rep.rows {
		bad = append(bad, r.Missing...)
		bad = append(bad, r.NoReason...)
	}
	if len(bad) > 0 {
		return fmt.Errorf("%d item(s) need a console control or an allowlist reason: %s", len(bad), strings.Join(bad, ", "))
	}
	return nil
}
