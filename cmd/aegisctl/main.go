// Command aegisctl is the OSS CLI client for Aegis's /api/v1/* Control API.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/doppelops/aegis/internal/apiclient"
	"github.com/doppelops/aegis/internal/tui"
)

var version, commit, date = "dev", "none", "unknown"

type app struct {
	client     *apiclient.Client
	jsonOutput bool
	stdout     io.Writer
	stderr     io.Writer
	getenv     func(string) string
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if err := runCLI(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		fmt.Fprintf(os.Stderr, "aegisctl: %s\n", sanitizeTerm(err.Error()))
		os.Exit(1)
	}
}

func runCLI(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("aegisctl", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		_, _ = fmt.Fprint(stderr, `Usage: aegisctl [global flags] <command> [args]

Commands:
  status        Show node readiness, mode, routes, and uptime
  check         Check that hostnames listed in routes reach this Aegis (check <host>...)
  integrations  Test the Cloudflare connection (integrations test [cloudflare])
  export        Prepare bans for you to apply to Cloudflare yourself (export cloudflare [--format csv|json] [--manual-only])
  capabilities  Show Control API version, write flags, scopes, and endpoints
  decisions     Manage active decisions (list | add | delete)
  explain       Dry-run decision evaluation with score and audit trace
  events        List recent events or stream live events (--follow)
  config        Show redacted live config, or validate / apply (-f <file>)
  top           Live ANSI terminal dashboard
  version       Print build version and exit

Global flags (place before <command>):
`)
		fs.PrintDefaults()
	}
	socket := fs.String("socket", "", "Unix domain socket path (or AEGIS_SOCKET)")
	addr := fs.String("addr", "", "Control API URL (loopback or remote https:// with mTLS; or AEGIS_ADDR)")
	tokenFile := fs.String("token-file", "", "file containing admin bearer token (or AEGIS_TOKEN_FILE)")
	caCert := fs.String("ca-cert", "", "PEM CA certificate path for remote admin mTLS (or AEGIS_CA_CERT / AEGIS_CA_CERT_PEM)")
	clientCert := fs.String("client-cert", "", "PEM client certificate path for remote admin mTLS (or AEGIS_CLIENT_CERT / AEGIS_CLIENT_CERT_PEM)")
	clientKey := fs.String("client-key", "", "PEM client private key path for remote admin mTLS (or AEGIS_CLIENT_KEY / AEGIS_CLIENT_KEY_PEM)")
	jsonOut := fs.Bool("json", false, "output raw JSON (place global flags before subcommand)")
	showVersion := fs.Bool("version", false, "print build version and exit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	rest := fs.Args()
	if *showVersion {
		if len(rest) > 0 {
			return fmt.Errorf("version: unexpected arguments: %v", rest)
		}
		_, err := fmt.Fprintf(stdout, "aegisctl %s (commit %s, built %s)\n", version, commit, date)
		return err
	}
	if len(rest) == 0 {
		return errors.New("subcommand required: status, capabilities, decisions, explain, events, config, top, version")
	}
	if rest[0] == "version" {
		if len(rest) > 1 {
			return fmt.Errorf("version: unexpected arguments: %v", rest[1:])
		}
		_, err := fmt.Fprintf(stdout, "aegisctl %s (commit %s, built %s)\n", version, commit, date)
		return err
	}
	cfg, err := resolveClientConfig(fs, apiclient.Config{
		Socket: *socket, BaseURL: *addr, TLSCACert: *caCert, TLSCert: *clientCert, TLSKey: *clientKey,
	}, *tokenFile, getenv)
	if err != nil {
		return err
	}
	client, err := apiclient.New(cfg)
	if err != nil {
		return err
	}
	return (&app{client: client, jsonOutput: *jsonOut, stdout: stdout, stderr: stderr, getenv: getenv}).dispatch(ctx, rest[0], rest[1:])
}

// resolveClientConfig gives explicit transport flags precedence over opposite-transport env vars
// and avoids attaching an ambient AEGIS_TOKEN on Unix-socket requests.
func resolveClientConfig(fs *flag.FlagSet, cfg apiclient.Config, tokenFile string, getenv func(string) string) (apiclient.Config, error) {
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if !set["socket"] && !set["addr"] {
		cfg.Socket, cfg.BaseURL = getenv("AEGIS_SOCKET"), getenv("AEGIS_ADDR")
	}
	applyMTLSEnv(&cfg, set, getenv)
	if !set["token-file"] && cfg.Socket == "" {
		tokenFile = getenv("AEGIS_TOKEN_FILE")
	}
	if tokenFile != "" {
		var err error
		if cfg.Token, err = apiclient.ReadTokenFile(tokenFile); err != nil {
			return apiclient.Config{}, err
		}
	} else if cfg.Socket == "" {
		cfg.Token = getenv("AEGIS_TOKEN")
	}
	return cfg, nil
}

// applyMTLSEnv fills unset mTLS cert paths/PEMs from env unless Unix socket or explicit --addr http://... is selected.
func applyMTLSEnv(cfg *apiclient.Config, set map[string]bool, getenv func(string) string) {
	explicitHTTP := set["addr"] && strings.HasPrefix(strings.ToLower(strings.TrimSpace(cfg.BaseURL)), "http://")
	if cfg.Socket != "" || explicitHTTP {
		return
	}
	if !set["ca-cert"] {
		cfg.TLSCACert, cfg.TLSCACertPEM = getenv("AEGIS_CA_CERT"), getenv("AEGIS_CA_CERT_PEM")
	}
	if !set["client-cert"] {
		cfg.TLSCert, cfg.TLSCertPEM = getenv("AEGIS_CLIENT_CERT"), getenv("AEGIS_CLIENT_CERT_PEM")
	}
	if !set["client-key"] {
		cfg.TLSKey, cfg.TLSKeyPEM = getenv("AEGIS_CLIENT_KEY"), getenv("AEGIS_CLIENT_KEY_PEM")
	}
}

func (a *app) dispatch(ctx context.Context, cmd string, args []string) error {
	switch cmd {
	case "status":
		return a.cmdStatus(ctx, args)
	case "capabilities":
		return a.cmdCapabilities(ctx, args)
	case "check":
		return a.cmdCheck(ctx, args)
	case "integrations":
		return a.cmdIntegrations(ctx, args)
	case "export":
		return a.cmdExport(ctx, args)
	case "decisions":
		return a.cmdDecisions(ctx, args)
	case "explain":
		return a.cmdExplain(ctx, args)
	case "events":
		return a.cmdEvents(ctx, args)
	case "config":
		return a.cmdConfig(ctx, args)
	case "top":
		return a.cmdTop(ctx, args)
	default:
		return fmt.Errorf("unknown subcommand %q", cmd)
	}
}

func (a *app) cmdStatus(ctx context.Context, args []string) error {
	if len(args) > 0 {
		return fmt.Errorf("status: unexpected arguments: %v", args)
	}
	st, err := a.client.Status(ctx)
	if err != nil {
		return err
	}
	if a.jsonOutput {
		return writeJSON(a.stdout, st)
	}
	_, err = fmt.Fprintf(a.stdout, "ready: %t\nmode: %s\nenforcement: %s\nroutes: %d\nuptime_seconds: %d\n",
		st.Ready, sanitizeTerm(st.Mode), sanitizeTerm(st.Enforcement), st.Routes, st.UptimeSeconds)
	if err != nil {
		return err
	}
	if err := printRouteActivity(a.stdout, st); err != nil {
		return err
	}
	return printIntegrations(a.stdout, st.Integrations)
}

func sanitizeTerm(s string) string { return tui.Sanitize(s) }

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
