package aegiscmd

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

type keysetFile struct {
	ActiveKID string        `json:"active_kid"`
	Keys      []hs256KeyRec `json:"keys"`
}

type hs256KeyRec struct {
	KID       string `json:"kid"`
	Alg       string `json:"alg"`
	Secret    string `json:"secret"`
	CreatedAt string `json:"created_at"`
}

func runKeygen(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("aegis keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var outPath, outDir, hosts string
	var force, ifMissing, adminToken, secret, mtls bool
	var validFor time.Duration
	fs.StringVar(&outPath, "out", "", "output file path written with 0600 permissions (recommended over stdout redirection)")
	fs.BoolVar(&force, "force", false, "atomically replace an existing --out or --mtls file (discards prior keys)")
	fs.BoolVar(&ifMissing, "if-missing", false, "skip without error when --out already exists as a regular file")
	fs.BoolVar(&adminToken, "admin-token", false, "generate a 256-bit aegis_adm_ bearer token instead of keys.json")
	fs.BoolVar(&secret, "secret", false, "generate a 256-bit hex secret instead of keys.json (for passwords and API keys)")
	fs.BoolVar(&mtls, "mtls", false, "generate a dedicated P-384 admin mTLS bundle (CA, server, and client certs/keys) in --out-dir")
	fs.StringVar(&outDir, "out-dir", "", "output directory for --mtls PEM files (written with 0600 permissions)")
	fs.StringVar(&hosts, "hosts", "localhost,127.0.0.1,::1", "comma-separated DNS names and IPs for --mtls server certificate SANs")
	fs.DurationVar(&validFor, "valid-for", defaultMTLSValidFor, "leaf certificate validity duration for --mtls (default 8760h / 365d)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("keygen: unexpected positional arguments: %v", fs.Args())
	}
	if adminToken && secret {
		return errors.New("keygen: --admin-token and --secret cannot be combined")
	}
	if mtls {
		if adminToken || secret || outPath != "" || ifMissing {
			return errors.New("keygen: --mtls cannot be combined with --admin-token, --secret, --out, or --if-missing")
		}
		return runMTLSKeygen(outDir, hosts, validFor, force, stdout)
	}
	if err := validateKeygenOutFlags(fs, outDir, outPath, force, ifMissing); err != nil {
		return err
	}

	gen := func() ([]byte, error) { return generateKeyMaterial(adminToken) }
	if secret {
		gen = generateSecret
	}
	payload, err := gen()
	if err != nil {
		return err
	}
	if outPath == "" {
		_, err = stdout.Write(payload)
		return err
	}
	if ifMissing {
		return writeSecretFileIfMissing(outPath, payload)
	}
	return writeSecretFile(outPath, payload, force)
}

func writeSecretFileIfMissing(path string, data []byte) error {
	err := writeSecretFile(path, data, false)
	if !errors.Is(err, os.ErrExist) {
		return err
	}
	info, statErr := os.Lstat(path)
	if statErr != nil {
		return fmt.Errorf("keygen: stat existing %q: %w", path, statErr)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("keygen: existing %q is not a regular file", path)
	}
	return nil
}

func validateKeygenOutFlags(fs *flag.FlagSet, outDir, outPath string, force, ifMissing bool) error {
	if outDir != "" {
		return errors.New("keygen: --out-dir is only valid with --mtls")
	}
	var outFlagSet bool
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "out" {
			outFlagSet = true
		}
	})
	if outFlagSet && outPath == "" {
		return errors.New("keygen: --out must not be empty")
	}
	if ifMissing && force {
		return errors.New("keygen: --if-missing cannot be combined with --force")
	}
	if ifMissing && outPath == "" {
		return errors.New("keygen: --if-missing requires --out")
	}
	return nil
}

func generateSecret() ([]byte, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("keygen: read entropy: %w", err)
	}
	return []byte(hex.EncodeToString(b) + "\n"), nil
}

func generateKeyMaterial(adminToken bool) ([]byte, error) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, fmt.Errorf("keygen: read entropy: %w", err)
	}
	if adminToken {
		return []byte("aegis_adm_" + base64.RawURLEncoding.EncodeToString(secret) + "\n"), nil
	}
	kidBytes := make([]byte, 8)
	if _, err := rand.Read(kidBytes); err != nil {
		return nil, fmt.Errorf("keygen: read kid entropy: %w", err)
	}
	kid := "k-" + hex.EncodeToString(kidBytes)
	doc := keysetFile{
		ActiveKID: kid,
		Keys: []hs256KeyRec{{
			KID:       kid,
			Alg:       "HS256",
			Secret:    base64.RawURLEncoding.EncodeToString(secret),
			CreatedAt: time.Now().UTC().Format(time.RFC3339),
		}},
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("keygen: marshal keys.json: %w", err)
	}
	return append(raw, '\n'), nil
}

func writeSecretFile(path string, data []byte, force bool) error {
	if !force {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // operator-supplied output path with strict 0600 permissions
		if err != nil {
			return fmt.Errorf("keygen: create %q (use --force to overwrite): %w", path, err)
		}
		_, writeErr := f.Write(data)
		syncErr := f.Sync()
		closeErr := f.Close()
		if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
			_ = os.Remove(path)
			return err
		}
		return nil
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".aegis-keygen-*")
	if err != nil {
		return fmt.Errorf("keygen: create temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("keygen: chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("keygen: write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("keygen: sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("keygen: close temp file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		cleanup()
		return fmt.Errorf("keygen: replace %q: %w", path, err)
	}
	return nil
}
