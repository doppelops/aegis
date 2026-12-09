package main

import (
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/doppelops/aegis/internal/config"
)

const maxWatchHashBytes = 16 << 20

type fileFingerprint struct {
	exists  bool
	size    int64
	modNs   int64
	target  string
	sum     [sha256.Size]byte
	hashed  bool
	errKind string
}

// fileWatcher polls watched config, key, certificate, secret, and feed files via FIFO-safe stat + SHA-256
// content hashing (and symlink resolution for K8s ConfigMap/Secret ..data swaps) with zero third-party deps.
type fileWatcher struct {
	enabled  bool
	interval time.Duration
	paths    []string
	snaps    map[string]fileFingerprint
}

func newFileWatcher(configPath string, cfg config.Config, preSnaps map[string]fileFingerprint) *fileWatcher {
	w := &fileWatcher{}
	w.applySnapshot(configPath, cfg, nil, preSnaps)
	return w
}

// applySnapshot installs pre-read baselines so edits landing during startup/reload are never silently lost.
// When pendingCfg is non-nil (config loaded, applyReload failed), its paths are unioned so newly referenced
// K8s Secrets/feeds trigger automatic recovery as soon as they finish propagating.
func (w *fileWatcher) applySnapshot(configPath string, liveCfg config.Config, pendingCfg *config.Config, preSnaps map[string]fileFingerprint) {
	w.enabled = liveCfg.Server.WatchReload && configPath != ""
	w.interval = liveCfg.Server.WatchInterval.Duration()
	paths := watchedPaths(configPath, liveCfg)
	if pendingCfg != nil {
		for _, p := range watchedPaths(configPath, *pendingCfg) {
			if !slices.Contains(paths, p) {
				paths = append(paths, p)
			}
		}
		slices.Sort(paths)
	}
	w.paths = paths
	w.snaps = make(map[string]fileFingerprint, len(paths))
	if w.enabled {
		for _, p := range paths {
			if fp, ok := preSnaps[p]; ok {
				w.snaps[p] = fp
			} else {
				w.snaps[p] = fingerprintFile(p)
			}
		}
	}
}

func snapshotPaths(paths []string, preset map[string]fileFingerprint) map[string]fileFingerprint {
	out := make(map[string]fileFingerprint, len(paths))
	for _, p := range paths {
		if fp, ok := preset[p]; ok {
			out[p] = fp
		} else {
			out[p] = fingerprintFile(p)
		}
	}
	return out
}

// poll reports whether any watched file's content, metadata, or symlink target changed since the last snapshot.
// Updating w.snaps before returning ensures a corrupt file triggers one failed reload rather than periodic spam.
func (w *fileWatcher) poll() bool {
	if !w.enabled || len(w.paths) == 0 {
		return false
	}
	changed := false
	next := make(map[string]fileFingerprint, len(w.paths))
	for _, p := range w.paths {
		fp := fingerprintFile(p)
		next[p] = fp
		if prev, ok := w.snaps[p]; !ok || prev != fp {
			changed = true
		}
	}
	w.snaps = next
	return changed
}

func watchedPaths(configPath string, cfg config.Config) []string {
	if configPath == "" {
		return nil
	}
	raw := []string{
		configPath,
		cfg.Challenge.Token.SigningKeysFile,
		cfg.Server.Admin.TokenFile,
		cfg.Server.Admin.MTLSClientCAFile,
		cfg.Server.Admin.TLSCertFile,
		cfg.Server.Admin.TLSKeyFile,
		cfg.Identity.TrustedSecretFile,
		cfg.Identity.GeoIPASNMMDB,
		cfg.Identity.GeoIPCountryMMDB,
	}
	if cfg.Server.TLS.Enabled {
		raw = append(raw, cfg.Server.TLS.CertFile, cfg.Server.TLS.KeyFile)
	}
	for _, f := range cfg.Feeds {
		if f.Type == "file" {
			raw = append(raw, f.Path)
		}
	}
	for _, d := range cfg.WebBotAuth.Directories {
		raw = append(raw, d.Path)
	}
	if cfg.CrowdSec.APIKeyFile != "" {
		raw = append(raw, cfg.CrowdSec.APIKeyFile)
	}
	if cfg.CrowdSec.PasswordFile != "" {
		raw = append(raw, cfg.CrowdSec.PasswordFile)
	}
	if cfg.Cloudflare.APITokenFile != "" {
		raw = append(raw, cfg.Cloudflare.APITokenFile)
	}
	raw = append(raw, cfg.Policies.AnubisImports...)
	if cfg.Challenge.TemplatesDir != "" {
		raw = append(raw,
			filepath.Join(cfg.Challenge.TemplatesDir, "pow.html"),
			filepath.Join(cfg.Challenge.TemplatesDir, "metarefresh.html"),
		)
	}
	out := make([]string, 0, len(raw))
	for _, p := range raw {
		if p == "" {
			continue
		}
		if clean := filepath.Clean(p); !slices.Contains(out, clean) {
			out = append(out, clean)
		}
	}
	slices.Sort(out)
	return out
}

func fingerprintFile(path string) fileFingerprint {
	info, err := config.StatRegularFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fileFingerprint{errKind: "missing"}
		}
		if errors.Is(err, config.ErrNonRegularFile) {
			return fileFingerprint{errKind: "non-regular"}
		}
		return fileFingerprint{errKind: "stat"}
	}
	target, _ := filepath.EvalSymlinks(path)
	fp := fileFingerprint{exists: true, size: info.Size(), modNs: info.ModTime().UnixNano(), target: target}
	if info.Size() > maxWatchHashBytes {
		return fp
	}
	f, fInfo, err := config.OpenRegularFile(path)
	if err != nil {
		if errors.Is(err, config.ErrNonRegularFile) {
			return fileFingerprint{errKind: "non-regular"}
		}
		return fileFingerprint{errKind: "open"}
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxWatchHashBytes+1))
	if err != nil {
		return fileFingerprint{errKind: "read"}
	}
	if n > maxWatchHashBytes {
		fp.size, fp.modNs = fInfo.Size(), fInfo.ModTime().UnixNano()
		return fp
	}
	fp.size, fp.modNs, fp.hashed = fInfo.Size(), fInfo.ModTime().UnixNano(), true
	h.Sum(fp.sum[:0])
	return fp
}
