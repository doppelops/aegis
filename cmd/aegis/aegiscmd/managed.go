package aegiscmd

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/ingress/admin"
)

// managedSecretsDir is where secrets saved from the console live: next to the state database, which
// is already a private, writable, persistent directory, or else next to the config file.
func managedSecretsDir(cfg config.Config, configPath string) (string, error) {
	if cfg.Store.Path != "" {
		return filepath.Abs(filepath.Join(filepath.Dir(cfg.Store.Path), "secrets"))
	}
	return filepath.Abs(filepath.Join(filepath.Dir(configPath), ".secrets"))
}

func (rt *runtimeState) manageConfigHook() func(admin.ConfigEdit) ([]string, error) {
	if rt.configPath == "" {
		return nil
	}
	return rt.applyManagedConfig
}

// applyManagedConfig runs a connection edit under the reload lock, so it cannot overwrite a
// concurrent change and the file watcher cannot load a half-saved one. If the new config does not
// apply, the secret files are put back as they were.
func (rt *runtimeState) applyManagedConfig(edit admin.ConfigEdit) ([]string, error) {
	rt.reloadMu.Lock()
	defer rt.reloadMu.Unlock()
	dir, err := managedSecretsDir(rt.bootCfg, rt.configPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", admin.ErrConfigUnavailable, err)
	}
	change, err := edit(rt.liveCfg, dir)
	if err != nil {
		return nil, err
	}
	raw, err := config.MarshalYAML(change.Next)
	if err != nil {
		return nil, err
	}
	next, err := config.Decode(bytes.NewReader(raw)) // validate exactly what will be on disk
	if err != nil {
		return nil, err
	}
	restore, err := rt.writeSecrets(dir, change.Secrets)
	if err != nil {
		return nil, fmt.Errorf("%w: save secret: %v", admin.ErrConfigUnavailable, err)
	}
	warnings, err := rt.applyConfigLocked(raw, next)
	if err != nil {
		restore()
		return nil, err
	}
	return append(warnings, rt.removeSecrets(dir, change.Remove, next)...), nil
}

// writeSecrets writes each secret file and returns a function that undoes all of it.
func (rt *runtimeState) writeSecrets(dir string, secrets map[string]string) (restore func(), err error) {
	var undos []func() error
	restore = func() {
		for _, undo := range undos {
			if undoErr := undo(); undoErr != nil {
				rt.logger.Error("could not restore a saved secret after a failed change", "error", undoErr)
			}
		}
	}
	for name, value := range secrets {
		undo, err := replaceSecretFile(dir, name, value)
		if err != nil {
			restore()
			return nil, err
		}
		undos = append(undos, undo)
	}
	return restore, nil
}

// removeSecrets deletes managed files cfg no longer reads, returning a warning for any that stay.
func (rt *runtimeState) removeSecrets(dir string, names []string, cfg config.Config) (warnings []string) {
	used := secretFilePaths(cfg)
	for _, name := range names {
		path := filepath.Join(dir, name)
		if slices.Contains(used, path) {
			continue
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			rt.logger.Warn("could not delete an unused secret file", "error", err)
			warnings = append(warnings, "the old secret file "+name+" could not be deleted")
		}
	}
	return warnings
}

// secretFilePaths lists the secret files cfg reads for the settings the console can manage.
func secretFilePaths(cfg config.Config) []string {
	paths := []string{cfg.Cloudflare.APITokenFile}
	for _, w := range cfg.Alerts.Webhooks {
		paths = append(paths, w.URLFile)
	}
	return paths
}

// replaceSecretFile writes value to dir/name (directory 0700, file 0600) and returns a function that
// puts back what was there before.
func replaceSecretFile(dir, name, value string) (undo func() error, err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // a directory needs the execute bit
		return nil, err
	}
	path := filepath.Join(dir, name)
	undo = func() error { return os.Remove(path) }
	switch old, err := config.ReadBoundedRegularFile(path, 64<<10); {
	case err == nil:
		undo = func() error { return writeSecretFile(path, old, true) }
	case !errors.Is(err, fs.ErrNotExist):
		return nil, err
	}
	if err := writeSecretFile(path, []byte(value), true); err != nil {
		return nil, err
	}
	return undo, nil
}
