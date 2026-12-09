package admin

import (
	"context"
	"fmt"
	"io/fs"
	"net"
	"os"
)

type unixConnKey struct{}

// OpenUnixSocket listens on a 0660 Unix domain socket at path. A stale socket is replaced, but any
// non-socket file or a socket with a live listener is refused so a typo can never clobber data.
func OpenUnixSocket(path string) (net.Listener, error) {
	fi, err := os.Lstat(path)
	switch {
	case err == nil && fi.Mode().Type() != fs.ModeSocket:
		return nil, fmt.Errorf("admin: refusing to replace non-socket file at unix_socket %q", path)
	case err == nil:
		if c, dialErr := net.Dial("unix", path); dialErr == nil {
			_ = c.Close()
			return nil, fmt.Errorf("admin: unix_socket %q is in use by another process", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, fmt.Errorf("admin: remove stale unix_socket: %w", err)
		}
	case !os.IsNotExist(err):
		return nil, fmt.Errorf("admin: stat unix_socket: %w", err)
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("admin: listen unix_socket: %w", err)
	}
	// Fail closed: a socket left at umask-derived permissions could admit unintended local users.
	if err := os.Chmod(path, 0o660); err != nil { //nolint:gosec // G302: 0660 is the documented socket mode so an operator group can connect
		_ = ln.Close()
		return nil, fmt.Errorf("admin: chmod unix_socket 0660: %w", err)
	}
	return ln, nil
}

// WithUnixConn is an http.Server.ConnContext hook marking requests that arrived over a Unix socket,
// whose 0660 filesystem permissions authenticate the peer in place of a bearer token.
func WithUnixConn(ctx context.Context, c net.Conn) context.Context {
	if _, ok := c.(*net.UnixConn); !ok {
		return ctx
	}
	return context.WithValue(ctx, unixConnKey{}, true)
}

func isUnixConn(ctx context.Context) bool {
	v, _ := ctx.Value(unixConnKey{}).(bool)
	return v
}
