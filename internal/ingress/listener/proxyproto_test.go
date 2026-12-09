package listener_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/ingress/listener"
)

func makeProxyV2(cmd byte, famProto byte, payload []byte) []byte {
	hdr := make([]byte, 16)
	copy(hdr[:12], "\r\n\r\n\x00\r\nQUIT\n")
	hdr[12] = 0x20 | (cmd & 0x0f)
	hdr[13] = famProto
	binary.BigEndian.PutUint16(hdr[14:16], uint16(len(payload))) //nolint:gosec // small test payload
	return append(hdr, payload...)
}

func TestParseProxyV2(t *testing.T) {
	v4 := make([]byte, 12)
	copy(v4[0:4], net.ParseIP("203.0.113.5").To4())
	copy(v4[4:8], net.ParseIP("127.0.0.1").To4())
	binary.BigEndian.PutUint16(v4[8:10], 54321)
	binary.BigEndian.PutUint16(v4[10:12], 8080)
	// Include a 4-byte trailing TLV + following HTTP payload to verify exact byte consumption.
	v4WithTLV := append(append([]byte{}, v4...), 0x01, 0x00, 0x01, 'A')
	stream := bytes.NewReader(append(makeProxyV2(1, 0x11, v4WithTLV), "GET /"...))
	addr, err := listener.ParseProxyV2(stream)
	if err != nil {
		t.Fatalf("ParseProxyV2 IPv4: %v", err)
	}
	tcpAddr, ok := addr.(*net.TCPAddr)
	if !ok || tcpAddr.IP.String() != "203.0.113.5" || tcpAddr.Port != 54321 {
		t.Fatalf("IPv4 addr = %v, want 203.0.113.5:54321", addr)
	}
	rest, _ := io.ReadAll(stream)
	if string(rest) != "GET /" {
		t.Fatalf("remaining stream = %q, want %q", string(rest), "GET /")
	}

	v6 := make([]byte, 36)
	copy(v6[0:16], net.ParseIP("2001:db8::42").To16())
	copy(v6[16:32], net.ParseIP("::1").To16())
	binary.BigEndian.PutUint16(v6[32:34], 44444)
	addr6, err := listener.ParseProxyV2(bytes.NewReader(makeProxyV2(1, 0x21, v6)))
	if err != nil || addr6.String() != "[2001:db8::42]:44444" {
		t.Fatalf("IPv6 addr = (%v, %v), want [2001:db8::42]:44444", addr6, err)
	}

	// Malformed, LOCAL, UNSPEC, v1, oversized, or unsupported inputs must all fail closed.
	badInputs := [][]byte{
		[]byte("PROXY TCP4 1.2.3.4 5.6.7.8 1234 80\r\n"), // v1 rejected
		[]byte("short"),
		makeProxyV2(0, 0x00, nil),                     // LOCAL rejected (prevents LB peer spoofing)
		makeProxyV2(1, 0x00, nil),                     // PROXY + UNSPEC rejected
		makeProxyV2(2, 0x11, v4),                      // invalid command 2
		makeProxyV2(1, 0x11, v4[:8]),                  // truncated IPv4 payload
		makeProxyV2(1, 0x21, v6[:20]),                 // truncated IPv6 payload
		makeProxyV2(1, 0x12, v4),                      // unsupported UDP family
		makeProxyV2(1, 0x11, make([]byte, 4097)),      // exceeds maxProxyV2Payload
	}
	for i, raw := range badInputs {
		if _, err := listener.ParseProxyV2(bytes.NewReader(raw)); !errors.Is(err, listener.ErrInvalidProxyV2) {
			t.Fatalf("bad case %d: err = %v, want ErrInvalidProxyV2", i, err)
		}
	}
}

func TestProxyProtoListenerRejectsUntrustedPeerAndReloads(t *testing.T) {
	if _, err := listener.NewProxyProtoListener(nil, nil, nil); err == nil {
		t.Fatal("expected error for nil base listener")
	}
	baseLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	if _, err := listener.NewProxyProtoListener(baseLn, []string{"bad-cidr"}, nil); err == nil {
		_ = baseLn.Close()
		t.Fatal("expected error for invalid CIDR")
	}
	var rejected atomic.Int32
	ppLn, err := listener.NewProxyProtoListener(baseLn, []string{"10.0.0.0/8"}, func(_ net.Addr, _ error) {
		rejected.Add(1)
	})
	if err != nil {
		_ = baseLn.Close()
		t.Fatalf("NewProxyProtoListener: %v", err)
	}
	defer func() { _ = ppLn.Close() }()

	// Connection from 127.0.0.1 (outside 10.0.0.0/8) must fail with ErrUntrustedProxyPeer and invoke onReject.
	readErrCh := make(chan error, 1)
	go func() {
		c, acceptErr := ppLn.Accept()
		if acceptErr != nil {
			readErrCh <- acceptErr
			return
		}
		defer func() { _ = c.Close() }()
		var buf [8]byte
		_, readErr := c.Read(buf[:])
		readErrCh <- readErr
	}()
	cli, err := net.DialTimeout("tcp", ppLn.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	_, _ = cli.Write(makeProxyV2(1, 0x11, make([]byte, 12)))
	_ = cli.Close()
	if err := <-readErrCh; !errors.Is(err, listener.ErrUntrustedProxyPeer) || rejected.Load() != 1 {
		t.Fatalf("untrusted peer Read err = %v (rejected=%d), want ErrUntrustedProxyPeer and 1", err, rejected.Load())
	}

	// Reload trusted CIDRs to allow 127.0.0.1/32 and verify a real PROXY v2 connection now succeeds.
	commit, err := ppLn.PrepareReload([]string{"127.0.0.1/32"})
	if err != nil {
		t.Fatalf("PrepareReload: %v", err)
	}
	commit()
	assertProxyV2AcceptedAddr(t, ppLn, "198.51.100.22", 12345)
}

func assertProxyV2AcceptedAddr(t *testing.T, ppLn *listener.ProxyProtoListener, ip string, port uint16) {
	t.Helper()
	v4 := make([]byte, 12)
	copy(v4[0:4], net.ParseIP(ip).To4())
	copy(v4[4:8], net.ParseIP("127.0.0.1").To4())
	binary.BigEndian.PutUint16(v4[8:10], port)
	addrCh := make(chan string, 1)
	go func() {
		c, acceptErr := ppLn.Accept()
		if acceptErr != nil {
			addrCh <- "err:" + acceptErr.Error()
			return
		}
		defer func() { _ = c.Close() }()
		addrCh <- c.RemoteAddr().String()
	}()
	cli, err := net.DialTimeout("tcp", ppLn.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial after reload: %v", err)
	}
	_, _ = cli.Write(makeProxyV2(1, 0x11, v4))
	_ = cli.Close()
	want := net.JoinHostPort(ip, "12345")
	if got := <-addrCh; got != want {
		t.Fatalf("post-reload RemoteAddr = %q, want %q", got, want)
	}
}

func FuzzParseProxyV2(f *testing.F) {
	v4 := make([]byte, 12)
	copy(v4[0:4], net.ParseIP("203.0.113.5").To4())
	f.Add(makeProxyV2(1, 0x11, v4))
	f.Add(makeProxyV2(0, 0x00, nil))
	f.Add(makeProxyV2(1, 0x00, nil))
	f.Add([]byte("GET / HTTP/1.1\r\n\r\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		addr, err := listener.ParseProxyV2(bytes.NewReader(data))
		if err != nil {
			if !errors.Is(err, listener.ErrInvalidProxyV2) || addr != nil {
				t.Fatalf("unexpected error result (%v, %v)", addr, err)
			}
		} else if addr == nil {
			t.Fatal("nil error must always return a non-nil resolved net.Addr")
		}
	})
}
