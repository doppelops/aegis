package aegiscmd

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/doppelops/aegis/internal/config"
)

const maxSeedConfigBytes = 1 << 20

// runInitConfig copies a starter config to a writable location, so a container can seed the
// config volume itself (as its own user) instead of needing a separate init container.
func runInitConfig(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("aegis init-config", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var from, out string
	var ifMissing bool
	fs.StringVar(&from, "from", "", "starter config to copy (a regular file, at most 1 MiB)")
	fs.StringVar(&out, "out", "", "where to write the config (written with 0600 permissions)")
	fs.BoolVar(&ifMissing, "if-missing", false, "do nothing when --out already exists, so edits survive a redeploy")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("init-config: unexpected arguments: %v", fs.Args())
	}
	if from == "" || out == "" {
		return errors.New("init-config: both --from and --out are required")
	}
	data, err := config.ReadBoundedRegularFile(from, maxSeedConfigBytes)
	if err != nil {
		return fmt.Errorf("init-config: read --from: %w", err)
	}
	wrote, err := seedConfig(out, data, ifMissing)
	if err != nil {
		return fmt.Errorf("init-config: %w", err)
	}
	msg := "wrote " + out
	if !wrote {
		msg = out + " already exists; left unchanged"
	}
	_, err = fmt.Fprintln(stdout, msg)
	return err
}

// seedConfig writes data to path atomically. It never writes through a symlink. With ifMissing an
// existing regular file is left alone and wrote is false.
func seedConfig(path string, data []byte, ifMissing bool) (wrote bool, err error) {
	switch info, statErr := os.Lstat(path); {
	case statErr == nil && !info.Mode().IsRegular():
		return false, fmt.Errorf("%q exists and is not a regular file (symlinks are refused)", path)
	case statErr == nil && ifMissing:
		return false, nil
	case statErr != nil && !errors.Is(statErr, os.ErrNotExist):
		return false, statErr
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".aegis-init-*")
	if err != nil {
		return false, err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // after a rename it is already gone; after a link it drops the spare name
	if err = writeSyncClose(tmp, data); err != nil {
		return false, err
	}
	if !ifMissing {
		return true, os.Rename(tmpName, path)
	}
	// Link refuses to replace an existing file, so a racing writer is never overwritten.
	if err = os.Link(tmpName, path); errors.Is(err, os.ErrExist) {
		return false, nil
	}
	return err == nil, err
}

func writeSyncClose(f *os.File, data []byte) error {
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	_, werr := f.Write(data)
	serr := f.Sync()
	return errors.Join(werr, serr, f.Close())
}
