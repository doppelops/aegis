// Package listener provides direct static-cert TLS termination with native JA4 fingerprinting (ADR-0007)
// and trusted PROXY protocol v2 header parsing.
package listener

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sync/atomic"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
	"github.com/doppelops/aegis/pkg/ja4"
)

const maxTLSFileBytes = 1 << 20 // 1 MiB cap on static TLS cert/key PEM files

// trackedConn attaches a per-connection TLSInfo slot with zero global maps (bounded to active connections).
type trackedConn struct {
	net.Conn
	info atomic.Pointer[engine.TLSInfo]
}

// TLSListener terminates TLS with hot-reloadable static certificates and captures native JA4 via ClientHelloInfo.
type TLSListener struct {
	base   net.Listener
	cert   atomic.Pointer[tls.Certificate]
	tlsCfg *tls.Config
}

// NewTLSListener wraps base with static-cert TLS termination (TLS 1.2+ with Go 1.26 hybrid PQ defaults).
func NewTLSListener(base net.Listener, certFile, keyFile string) (*TLSListener, error) {
	if base == nil {
		return nil, errors.New("listener: base net.Listener is required")
	}
	l := &TLSListener{base: base}
	if err := l.Reload(certFile, keyFile); err != nil {
		return nil, err
	}
	l.tlsCfg = &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1"},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return l.cert.Load(), nil
		},
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			if tc, ok := chi.Conn.(*trackedConn); ok {
				info := &engine.TLSInfo{
					JA4:        ja4.FromClientHello(chi),
					ServerName: chi.ServerName,
				}
				tc.info.Store(info)
			}
			return nil, nil
		},
	}
	return l, nil
}

// PrepareReload loads a certificate/key pair without mutating active state and returns an infallible commit function.
func (l *TLSListener) PrepareReload(certFile, keyFile string) (func(), error) {
	certPEM, err := config.ReadBoundedRegularFile(certFile, maxTLSFileBytes)
	if err != nil {
		return nil, fmt.Errorf("listener: load TLS keypair: %w", err)
	}
	keyPEM, err := config.ReadBoundedRegularFile(keyFile, maxTLSFileBytes)
	if err != nil {
		return nil, fmt.Errorf("listener: load TLS keypair: %w", err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("listener: load TLS keypair: %w", err)
	}
	return func() { l.cert.Store(&pair) }, nil
}

// Reload loads a certificate/key pair from disk and atomically swaps it without dropping connections.
func (l *TLSListener) Reload(certFile, keyFile string) error {
	commit, err := l.PrepareReload(certFile, keyFile)
	if err != nil {
		return err
	}
	commit()
	return nil
}

// Accept accepts the next TCP connection and wraps it in a TLS server connection carrying a JA4 slot.
func (l *TLSListener) Accept() (net.Conn, error) {
	raw, err := l.base.Accept()
	if err != nil {
		return nil, err
	}
	return tls.Server(&trackedConn{Conn: raw}, l.tlsCfg), nil
}

// Close closes the underlying listener.
func (l *TLSListener) Close() error { return l.base.Close() }

// Addr returns the underlying listener's network address.
func (l *TLSListener) Addr() net.Addr { return l.base.Addr() }

// ConnContext attaches the connection's TLSInfo slot to the HTTP server's per-connection context.
// Go invokes ConnContext before the TLS handshake; GetConfigForClient populates the slot during handshake.
func (l *TLSListener) ConnContext(ctx context.Context, c net.Conn) context.Context {
	if tlsConn, ok := c.(*tls.Conn); ok {
		if tc, ok := tlsConn.NetConn().(*trackedConn); ok {
			return engine.WithTLSInfoSlot(ctx, &tc.info)
		}
	}
	return ctx
}
