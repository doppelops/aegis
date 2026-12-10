package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/doppelops/aegis/internal/apiclient"
)

// errNotBehind makes aegisctl exit non-zero when a checked hostname does not reach this Aegis.
var errNotBehind = errors.New("check: not every hostname is behind this Aegis")

func (a *app) cmdCheck(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("check: at least one hostname required (a host listed in a route)")
	}
	results := make([]apiclient.SiteCheck, 0, len(args))
	allBehind := true
	for _, host := range args {
		res, err := a.client.SiteCheck(ctx, host)
		if err != nil {
			return fmt.Errorf("check %s: %w", host, err)
		}
		results = append(results, res)
		allBehind = allBehind && res.BehindAegis && len(res.Problems) == 0
	}
	if a.jsonOutput {
		if err := writeJSON(a.stdout, results); err != nil {
			return err
		}
	} else {
		for _, res := range results {
			printSiteCheck(a.stdout, res)
		}
	}
	if !allBehind {
		return errNotBehind
	}
	return nil
}

func printSiteCheck(w io.Writer, res apiclient.SiteCheck) {
	verdict := "no"
	if res.BehindAegis {
		verdict = "yes"
	}
	_, _ = fmt.Fprintf(w, "%s\n  behind Aegis: %s\n  route: %s\n", sanitizeTerm(res.Host), verdict, sanitizeTerm(res.Route))
	if res.Seen != nil {
		trusted := "no"
		if res.Seen.TrustedPeer {
			trusted = "yes"
		}
		_, _ = fmt.Fprintf(w, "  matched route: %s\n  mode: %s\n  sender: %s (trusted: %s)\n  visitor IP seen: %s\n",
			sanitizeTerm(res.Seen.Route), sanitizeTerm(res.Mode), sanitizeTerm(res.Seen.Peer), trusted, sanitizeTerm(res.Seen.ClientIP))
	}
	for _, p := range res.Problems {
		_, _ = fmt.Fprintf(w, "  problem: %s\n", sanitizeTerm(p))
	}
}

// printRouteActivity lists each route's mode, request count and last request, then hosts that matched no route.
func printRouteActivity(w io.Writer, st apiclient.Status) error {
	if len(st.RouteActivity) == 0 {
		return nil
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "\nROUTE\tMODE\tREQUESTS\tLAST REQUEST\tHOSTS")
	for _, rt := range st.RouteActivity {
		last := "never"
		if !rt.LastRequestAt.IsZero() {
			last = rt.LastRequestAt.UTC().Format(time.RFC3339)
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\n", sanitizeTerm(rt.Name), sanitizeTerm(rt.Mode), rt.Requests, last, sanitizeTerm(strings.Join(rt.Hosts, ",")))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if st.Unmatched.Requests == 0 {
		return nil
	}
	_, _ = fmt.Fprintf(w, "\nunmatched requests: %d\n", st.Unmatched.Requests)
	for _, u := range st.Unmatched.Hosts {
		_, _ = fmt.Fprintf(w, "  %s  %d  last %s\n", sanitizeTerm(u.Host), u.Requests, u.LastRequestAt.UTC().Format(time.RFC3339))
	}
	return nil
}
