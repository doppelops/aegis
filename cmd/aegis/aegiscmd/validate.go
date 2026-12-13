package aegiscmd

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/waf"
)

// validateResult is the --json output of `aegis validate`.
type validateResult struct {
	Valid    bool     `json:"valid"`
	Error    string   `json:"error,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

// runValidate checks a config file without starting Aegis: no sockets are opened, no secret,
// key, feed or certificate files are read (so it works before `aegis keygen` has run), and
// nothing is written. It reports the same load errors, rule (CEL) errors, firewall rule errors
// and "loads but probably wrong" warnings that startup and a reload would.
func runValidate(args []string, getenv func(string) string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("aegis validate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var path string
	var strict, asJSON bool
	fs.StringVar(&path, "config", getenv("AEGIS_CONFIG"), "path to aegis.yaml (or AEGIS_CONFIG)")
	fs.BoolVar(&strict, "strict", false, "exit non-zero when there are warnings, not only errors")
	fs.BoolVar(&asJSON, "json", false, `print {"valid":...,"error":...,"warnings":[...]} instead of text`)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("validate: unexpected arguments: %v", fs.Args())
	}
	if path == "" {
		return errors.New("validate: no config file given; pass --config /path/to/aegis.yaml (or set AEGIS_CONFIG)")
	}
	warnings, routes, err := checkConfigFile(path)
	if err == nil && strict && len(warnings) > 0 {
		err = fmt.Errorf("%d warnings (--strict)", len(warnings))
	}
	return reportValidate(stdout, asJSON, path, routes, warnings, err)
}

func checkConfigFile(path string) (warnings []string, routes int, err error) {
	cfg, err := config.Load(path)
	if err != nil {
		return nil, 0, err
	}
	if err = dryRunValidateConfig(cfg, cfg); err != nil {
		return nil, 0, err
	}
	if cfg.WAF.Enabled {
		if _, err = waf.New(cfg.WAF); err != nil {
			return nil, 0, fmt.Errorf("config: %w", err)
		}
	}
	return cfg.Lint(), len(cfg.Server.Proxy.Routes), nil
}

func reportValidate(stdout io.Writer, asJSON bool, path string, routes int, warnings []string, checkErr error) error {
	var err error
	if asJSON {
		err = writeValidateJSON(stdout, warnings, checkErr)
	} else {
		err = writeValidateText(stdout, path, routes, warnings, checkErr != nil)
	}
	if err != nil {
		return err
	}
	if checkErr != nil {
		return fmt.Errorf("validate: %w", checkErr)
	}
	return nil
}

func writeValidateJSON(stdout io.Writer, warnings []string, checkErr error) error {
	res := validateResult{Valid: checkErr == nil, Warnings: warnings}
	if checkErr != nil {
		res.Error = checkErr.Error()
	}
	return json.NewEncoder(stdout).Encode(res)
}

// writeValidateText prints warnings and the OK line; a failure is returned as the command's error instead.
func writeValidateText(stdout io.Writer, path string, routes int, warnings []string, failed bool) error {
	for _, w := range warnings {
		if _, err := fmt.Fprintf(stdout, "warning: %s\n", w); err != nil {
			return err
		}
	}
	if failed {
		return nil
	}
	_, err := fmt.Fprintf(stdout, "%s: OK (%d routes, %d warnings)\n", path, routes, len(warnings))
	return err
}
