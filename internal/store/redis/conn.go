package redis

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/doppelops/aegis/pkg/engine"
)

// Options configures a Redis/Valkey HA StateStore backed by a local MemoryStore mirror.
type Options struct {
	Addr              string
	DB                int
	Username          string
	Password          string
	KeyPrefix         string
	TLSConfig         *tls.Config
	DialTimeout       time.Duration
	IOTimeout         time.Duration
	SyncInterval      time.Duration
	ReconnectBase     time.Duration
	ReconnectMax      time.Duration
	MaxEntries        int
	Clock             engine.Clock
	OnError           func(error)
	OnFallbackChanged func(active bool)
}

type client struct {
	conn      net.Conn
	r         *bufio.Reader
	w         *bufio.Writer
	ioTimeout time.Duration
}

func prepareTLSConfig(addr string, base *tls.Config) (*tls.Config, error) {
	cfg := base.Clone()
	if cfg.MinVersion == 0 {
		cfg.MinVersion = tls.VersionTLS13
	} else if cfg.MinVersion < tls.VersionTLS12 {
		return nil, errors.New("redis: tls MinVersion must be >= TLS 1.2")
	}
	if cfg.ServerName == "" && !cfg.InsecureSkipVerify {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("redis: parse tls server name from %q: %w", addr, err)
		}
		cfg.ServerName = host
	}
	return cfg, nil
}

func dialClient(ctx context.Context, opts Options) (*client, error) {
	dialer := &net.Dialer{Timeout: opts.DialTimeout}
	rawConn, err := dialer.DialContext(ctx, "tcp", opts.Addr)
	if err != nil {
		return nil, fmt.Errorf("redis: dial %q: %w", opts.Addr, err)
	}
	conn := rawConn
	if opts.TLSConfig != nil {
		tlsCfg, err := prepareTLSConfig(opts.Addr, opts.TLSConfig)
		if err != nil {
			_ = rawConn.Close()
			return nil, err
		}
		tlsConn := tls.Client(rawConn, tlsCfg)
		hsCtx, cancel := context.WithTimeout(ctx, opts.DialTimeout)
		err = tlsConn.HandshakeContext(hsCtx)
		cancel()
		if err != nil {
			_ = rawConn.Close()
			return nil, fmt.Errorf("redis: tls handshake %q: %w", opts.Addr, err)
		}
		conn = tlsConn
	}
	c := &client{
		conn:      conn,
		r:         bufio.NewReaderSize(conn, 16<<10),
		w:         bufio.NewWriterSize(conn, 16<<10),
		ioTimeout: opts.IOTimeout,
	}
	if err := c.handshake(ctx, opts); err != nil {
		_ = c.close()
		return nil, err
	}
	return c, nil
}

func (c *client) handshake(ctx context.Context, opts Options) error {
	if opts.Password != "" {
		var err error
		if opts.Username != "" {
			_, err = c.cmd(ctx, "AUTH", opts.Username, opts.Password)
		} else {
			_, err = c.cmd(ctx, "AUTH", opts.Password)
		}
		if err != nil {
			// Never include password material in error strings.
			return errors.New("redis: AUTH failed")
		}
	}
	if opts.DB > 0 {
		if _, err := c.cmd(ctx, "SELECT", strconv.Itoa(opts.DB)); err != nil {
			return fmt.Errorf("redis: SELECT %d: %w", opts.DB, err)
		}
	}
	pong, err := c.cmd(ctx, "PING")
	if err != nil {
		return fmt.Errorf("redis: PING: %w", err)
	}
	if (pong.kind != '+' && pong.kind != '$') || pong.str != "PONG" {
		return fmt.Errorf("redis: unexpected PING reply %q", pong.str)
	}
	return nil
}

func (c *client) cmd(ctx context.Context, args ...string) (respValue, error) {
	if err := ctx.Err(); err != nil {
		return respValue{}, err
	}
	stop := context.AfterFunc(ctx, func() { _ = c.conn.SetDeadline(time.Now()) })
	defer stop()
	defer func() { _ = c.conn.SetDeadline(time.Time{}) }()
	if err := c.conn.SetDeadline(time.Now().Add(c.ioTimeout)); err != nil {
		return respValue{}, err
	}
	if err := writeCommand(c.w, args...); err != nil {
		return respValue{}, err
	}
	v, err := readValue(c.r)
	if err != nil {
		return respValue{}, err
	}
	if v.kind == '-' {
		return respValue{}, fmt.Errorf("redis: server error: %s", v.str)
	}
	return v, nil
}

func (c *client) close() error {
	if c == nil || c.conn == nil {
		return nil
	}
	return c.conn.Close()
}
