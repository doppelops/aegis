package admin

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"time"

	"github.com/doppelops/aegis/internal/config"
)

const maxPEMFileBytes = 1 << 20 // 1 MiB cap on admin mTLS cert/key/CA PEM files

// MTLSListener wraps an admin TCP listener with TLS 1.3 mutual authentication and atomic SIGHUP rotation.
type MTLSListener struct {
	net.Listener
	cfg atomic.Pointer[tls.Config]
}

// NewMTLSListener validates and loads server cert/key and client CA bundle, returning a TLS 1.3 mTLS listener.
func NewMTLSListener(inner net.Listener, certFile, keyFile, caFile string) (*MTLSListener, error) {
	l := &MTLSListener{}
	commit, err := l.PrepareReload(certFile, keyFile, caFile)
	if err != nil {
		return nil, err
	}
	commit()
	l.Listener = tls.NewListener(inner, &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			return l.cfg.Load(), nil
		},
	})
	return l, nil
}

// PrepareReload loads and validates a replacement server cert/key and client CA pool without disrupting live traffic.
func (l *MTLSListener) PrepareReload(certFile, keyFile, caFile string) (func(), error) {
	certPEM, err := config.ReadBoundedRegularFile(certFile, maxPEMFileBytes)
	if err != nil {
		return nil, fmt.Errorf("admin mTLS cert: %w", err)
	}
	keyPEM, err := config.ReadBoundedRegularFile(keyFile, maxPEMFileBytes)
	if err != nil {
		return nil, fmt.Errorf("admin mTLS key: %w", err)
	}
	caPEM, err := config.ReadBoundedRegularFile(caFile, maxPEMFileBytes)
	if err != nil {
		return nil, fmt.Errorf("admin mTLS client CA: %w", err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("admin mTLS keypair: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("admin mTLS client CA file contained no valid PEM certificates")
	}
	next := &tls.Config{
		MinVersion:             tls.VersionTLS13,
		ClientAuth:             tls.RequireAndVerifyClientCert,
		ClientCAs:              pool,
		Certificates:           []tls.Certificate{cert},
		SessionTicketsDisabled: true, // ensure rotated ClientCAs take effect on every new connection
	}
	return func() { l.cfg.Store(next) }, nil
}

// VerifyPeer checks whether a previously handshaked TLS peer certificate still chains to the
// currently active ClientCAs, closing the keep-alive window across SIGHUP CA rotations.
func (l *MTLSListener) VerifyPeer(state *tls.ConnectionState, now time.Time) bool {
	if l == nil {
		return true
	}
	cfg := l.cfg.Load()
	if state == nil || len(state.PeerCertificates) == 0 || cfg == nil || cfg.ClientCAs == nil {
		return false
	}
	var intermediates *x509.CertPool
	if len(state.PeerCertificates) > 1 {
		intermediates = x509.NewCertPool()
		for _, ic := range state.PeerCertificates[1:] {
			intermediates.AddCert(ic)
		}
	}
	_, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{
		Roots:         cfg.ClientCAs,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	return err == nil
}
