package listener

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

const (
	proxyV2HeaderLen       = 16
	maxProxyV2Payload      = 4096 // bounded header/TLV budget to prevent pre-auth memory abuse
	proxyHeaderReadTimeout = 5 * time.Second
)

var (
	proxyV2Sig = [12]byte{'\r', '\n', '\r', '\n', 0x00, '\r', '\n', 'Q', 'U', 'I', 'T', '\n'}

	// ErrInvalidProxyV2 reports a malformed, truncated, oversized, or unsupported PROXY protocol v2 header.
	ErrInvalidProxyV2 = errors.New("listener: invalid PROXY protocol v2 header")
	// ErrUntrustedProxyPeer reports a connection from a peer outside identity.trusted_proxies on a PROXY v2 listener.
	ErrUntrustedProxyPeer = errors.New("listener: untrusted peer on PROXY protocol v2 listener")
)

// ParseProxyV2 reads and validates a single binary PROXY protocol v2 PROXY command header from r.
// LOCAL and UNSPEC headers are rejected (fail closed) so an L4 balancer's trusted peer address
// can never be mistaken for an HTTP proxy that stripped untrusted client headers.
func ParseProxyV2(r io.Reader) (net.Addr, error) {
	var hdr [proxyV2HeaderLen]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidProxyV2, err)
	}
	if !bytes.Equal(hdr[:12], proxyV2Sig[:]) || hdr[12] != 0x21 {
		return nil, ErrInvalidProxyV2
	}
	payloadLen := int(binary.BigEndian.Uint16(hdr[14:16]))
	if payloadLen > maxProxyV2Payload {
		return nil, ErrInvalidProxyV2
	}
	payload := make([]byte, payloadLen)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidProxyV2, err)
	}
	return decodeProxyV2Addr(hdr[13], payload)
}

func decodeProxyV2Addr(famProto byte, payload []byte) (net.Addr, error) {
	switch famProto {
	case 0x11: // AF_INET + STREAM
		if len(payload) < 12 {
			return nil, ErrInvalidProxyV2
		}
		ip := make(net.IP, 4)
		copy(ip, payload[0:4])
		return &net.TCPAddr{IP: ip, Port: int(binary.BigEndian.Uint16(payload[8:10]))}, nil
	case 0x21: // AF_INET6 + STREAM
		if len(payload) < 36 {
			return nil, ErrInvalidProxyV2
		}
		addr, ok := netip.AddrFromSlice(payload[0:16])
		if !ok {
			return nil, ErrInvalidProxyV2
		}
		addr = addr.Unmap()
		return &net.TCPAddr{IP: net.IP(addr.AsSlice()), Port: int(binary.BigEndian.Uint16(payload[32:34]))}, nil
	default:
		return nil, ErrInvalidProxyV2
	}
}

// ProxyProtoListener parses PROXY protocol v2 headers strictly from peers inside trusted_proxies.
// Header parsing runs lazily per-connection (never in Accept) with a bounded read deadline.
type ProxyProtoListener struct {
	base     net.Listener
	trusted  atomic.Pointer[[]netip.Prefix]
	onReject func(peer net.Addr, err error)
}

// NewProxyProtoListener wraps base to require valid PROXY protocol v2 headers from trustedCIDRs.
func NewProxyProtoListener(base net.Listener, trustedCIDRs []string, onReject func(peer net.Addr, err error)) (*ProxyProtoListener, error) {
	if base == nil {
		return nil, errors.New("listener: base net.Listener is required")
	}
	l := &ProxyProtoListener{base: base, onReject: onReject}
	commit, err := l.PrepareReload(trustedCIDRs)
	if err != nil {
		return nil, err
	}
	commit()
	return l, nil
}

// PrepareReload parses trustedCIDRs without mutating active state and returns an infallible commit function.
func (l *ProxyProtoListener) PrepareReload(trustedCIDRs []string) (func(), error) {
	prefixes := make([]netip.Prefix, 0, len(trustedCIDRs))
	for _, raw := range trustedCIDRs {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return nil, fmt.Errorf("listener: invalid trusted_proxies CIDR %q", raw)
		}
		prefixes = append(prefixes, p.Masked())
	}
	return func() { l.trusted.Store(&prefixes) }, nil
}

// Accept returns the next TCP connection wrapped to parse PROXY protocol v2 on first access.
func (l *ProxyProtoListener) Accept() (net.Conn, error) {
	raw, err := l.base.Accept()
	if err != nil {
		return nil, err
	}
	return &proxyConn{Conn: raw, trusted: *l.trusted.Load(), onReject: l.onReject}, nil
}

// Close closes the underlying listener.
func (l *ProxyProtoListener) Close() error { return l.base.Close() }

// Addr returns the underlying listener's network address.
func (l *ProxyProtoListener) Addr() net.Addr { return l.base.Addr() }

type proxyConn struct {
	net.Conn
	trusted    []netip.Prefix
	onReject   func(peer net.Addr, err error)
	once       sync.Once
	remoteAddr net.Addr
	err        error
}

func (c *proxyConn) ensureParsed() {
	c.once.Do(func() {
		if !peerInPrefixes(c.Conn.RemoteAddr(), c.trusted) {
			c.reject(ErrUntrustedProxyPeer)
			return
		}
		// net/http invokes RemoteAddr() before setting its own read deadline on the connection.
		_ = c.SetReadDeadline(time.Now().Add(proxyHeaderReadTimeout))
		addr, err := ParseProxyV2(c.Conn)
		_ = c.SetReadDeadline(time.Time{})
		if err != nil {
			c.reject(err)
			return
		}
		c.remoteAddr = addr
	})
}

func (c *proxyConn) reject(err error) {
	c.err = &net.OpError{Op: "read", Net: "tcp", Source: c.LocalAddr(), Addr: c.Conn.RemoteAddr(), Err: err}
	if c.onReject != nil {
		c.onReject(c.Conn.RemoteAddr(), err)
	}
	_ = c.Close()
}

func (c *proxyConn) Read(p []byte) (int, error) {
	c.ensureParsed()
	if c.err != nil {
		return 0, c.err
	}
	return c.Conn.Read(p)
}

func (c *proxyConn) RemoteAddr() net.Addr {
	c.ensureParsed()
	if c.remoteAddr != nil {
		return c.remoteAddr
	}
	return c.Conn.RemoteAddr()
}

func peerInPrefixes(addr net.Addr, prefixes []netip.Prefix) bool {
	if addr == nil {
		return false
	}
	var ip netip.Addr
	if tcp, ok := addr.(*net.TCPAddr); ok {
		ip = tcp.AddrPort().Addr()
	} else {
		host, _, err := net.SplitHostPort(addr.String())
		if err != nil {
			return false
		}
		if ip, err = netip.ParseAddr(host); err != nil {
			return false
		}
	}
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap().WithZone("")
	return slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Contains(ip) })
}
