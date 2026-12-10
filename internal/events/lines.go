package events

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/DeRuina/timberjack"

	"github.com/doppelops/aegis/pkg/engine"
)

// chunkBytes caps one write to the output. Writes always end on a line boundary, so a rotation never
// splits an event across two files.
const chunkBytes = 64 << 10

// LineWriter writes each event as one JSON object per line (events.outputs) to stdout or to a file.
// Files rotate with Timberjack (github.com/DeRuina/timberjack, a maintained lumberjack fork): old
// files are renamed with a timestamp, optionally compressed, and pruned by count and age.
type LineWriter struct {
	out    io.Writer
	closer io.Closer // nil for stdout
	buf    []byte
}

var _ Writer = (*LineWriter)(nil)

// NewStreamWriter writes JSON lines to w (stdout in production); it never closes w.
func NewStreamWriter(w io.Writer) *LineWriter {
	return &LineWriter{out: w}
}

// FileOptions configures a rotating file output. Zero values use the defaults.
type FileOptions struct {
	Path        string
	MaxSizeMB   int    // rotate at this size (default 100)
	MaxFiles    int    // old files to keep (default 5)
	MaxAgeDays  int    // delete old files older than this (checked at startup and each rotation); 0: no age limit
	Compression string // "none" (default), "gzip" or "zstd"
}

// OpenFileWriter appends JSON lines to o.Path. It opens the file once up front so a bad path fails
// at startup instead of on the first event.
func OpenFileWriter(o FileOptions) (*LineWriter, error) {
	if o.MaxSizeMB <= 0 {
		o.MaxSizeMB = 100
	}
	if o.MaxFiles <= 0 {
		o.MaxFiles = 5
	}
	if o.Compression == "" {
		o.Compression = "none"
	}
	f, err := os.OpenFile(o.Path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) // operator-configured events.outputs path
	if err != nil {
		return nil, fmt.Errorf("events: open output %q: %w", o.Path, err)
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("events: open output %q: %w", o.Path, err)
	}
	l := &timberjack.Logger{
		Filename:    o.Path,
		MaxSize:     o.MaxSizeMB,
		MaxBackups:  o.MaxFiles,
		MaxAge:      o.MaxAgeDays,
		Compression: o.Compression,
		FileMode:    0o600,
	}
	return &LineWriter{out: l, closer: l}, nil
}

// WriteBatch implements Writer.
func (w *LineWriter) WriteBatch(_ context.Context, batch []engine.Event) error {
	w.buf = w.buf[:0]
	for _, ev := range batch {
		line, err := json.Marshal(ev)
		if err != nil {
			return fmt.Errorf("events: encode event: %w", err)
		}
		if len(w.buf) > 0 && len(w.buf)+len(line)+1 > chunkBytes {
			if err := w.write(); err != nil {
				return err
			}
		}
		w.buf = append(append(w.buf, line...), '\n')
	}
	return w.write()
}

func (w *LineWriter) write() error {
	if len(w.buf) == 0 {
		return nil
	}
	_, err := w.out.Write(w.buf)
	w.buf = w.buf[:0]
	if err != nil {
		return fmt.Errorf("events: write output: %w", err)
	}
	return nil
}

// Close closes the file (stdout stays open). Nothing is buffered between batches.
func (w *LineWriter) Close() error {
	if w.closer == nil {
		return nil
	}
	return w.closer.Close()
}
