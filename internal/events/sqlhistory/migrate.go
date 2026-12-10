package sqlhistory

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"strings"
	"testing/fstest"

	"github.com/pressly/goose/v3"
)

// migrationFiles are the table changes, one folder per database (migrations/README.md).
//
//go:embed migrations
var migrationFiles embed.FS

// migrationsFor returns one database's migrations with the table prefix filled in. fstest.MapFS is
// only a map-backed fs.FS here (the standard library has no other in-memory one).
func migrationsFor(dir, prefix string) (fs.FS, error) {
	root := "migrations/" + dir
	entries, err := fs.ReadDir(migrationFiles, root)
	if err != nil {
		return nil, err
	}
	out := fstest.MapFS{}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		b, err := migrationFiles.ReadFile(root + "/" + e.Name())
		if err != nil {
			return nil, err
		}
		out[e.Name()] = &fstest.MapFile{Data: []byte(strings.ReplaceAll(string(b), "{{prefix}}", prefix)), Mode: 0o444}
	}
	return out, nil
}

// migrate runs goose: it records applied versions in {prefix}goose_db_version and holds the
// dialect's lock while it works. Tables migrated further by a newer Aegis are left alone.
func (h *History) migrate(ctx context.Context) error {
	fsys, err := migrationsFor(h.d.Name, h.o.Prefix)
	if err != nil {
		return err
	}
	logger := h.o.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	opts := []goose.ProviderOption{
		goose.WithTableName(h.o.Prefix + "goose_db_version"),
		goose.WithDisableGlobalRegistry(true),
		goose.WithSlog(logger.With("component", "event-history-migrations")),
	}
	if h.d.locker != nil {
		opt, err := h.d.locker(h.o.Prefix)
		if err != nil {
			return err
		}
		opts = append(opts, opt)
	}
	// Not closed: Provider.Close would close the shared connection pool.
	p, err := goose.NewProvider(h.d.goose, h.db, fsys, opts...)
	if err != nil {
		return err
	}
	// Up first: it holds the lock, including while it creates the version table, and on tables a
	// newer Aegis migrated it has nothing to do (migrations are numbered in order). Only then compare.
	_, upErr := p.Up(ctx)
	current, target, err := p.GetVersions(ctx)
	if err == nil && current > target {
		return fmt.Errorf("tables were migrated by a newer Aegis (version %d, this one knows %d)", current, target)
	}
	return errors.Join(upErr, err)
}
