package redis

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestDialClientAuthSelectPingAndTLS(t *testing.T) {
	srvTLS, cliTLS := testSelfSignedTLS(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvTLS)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveMiniRedis(c, "aegis", "secret-pass-42")
		}
	}()

	// Reject TLS < 1.2.
	badTLS := cliTLS.Clone()
	badTLS.MinVersion = tls.VersionTLS11
	if _, err := dialClient(context.Background(), Options{Addr: ln.Addr().String(), TLSConfig: badTLS, DialTimeout: time.Second, IOTimeout: time.Second}); err == nil {
		t.Fatal("expected TLS 1.1 rejection")
	}

	// Reject wrong password without echoing secret.
	if _, err := dialClient(context.Background(), Options{
		Addr: ln.Addr().String(), Username: "aegis", Password: "wrong-secret-xyz",
		TLSConfig: &tls.Config{RootCAs: cliTLS.RootCAs}, DialTimeout: time.Second, IOTimeout: time.Second,
	}); err == nil || strings.Contains(err.Error(), "wrong-secret-xyz") {
		t.Fatalf("bad auth err = %v, want redacted error", err)
	}

	// Valid ACL AUTH + SELECT + PING over auto-ServerName TLS 1.3.
	c, err := dialClient(context.Background(), Options{
		Addr: ln.Addr().String(), DB: 2, Username: "aegis", Password: "secret-pass-42",
		TLSConfig: &tls.Config{RootCAs: cliTLS.RootCAs}, DialTimeout: time.Second, IOTimeout: time.Second,
	})
	if err != nil {
		t.Fatalf("dialClient TLS: %v", err)
	}
	defer func() { _ = c.close() }()
	if pong, err := c.cmd(context.Background(), "PING"); err != nil || pong.str != "PONG" {
		t.Fatalf("PING = (%+v, %v), want PONG", pong, err)
	}
}

func serveMiniRedis(c net.Conn, user, pass string) {
	defer func() { _ = c.Close() }()
	r, w := bufio.NewReader(c), bufio.NewWriter(c)
	authed := pass == ""
	for {
		args, err := readMiniCmd(r)
		if err != nil || len(args) == 0 {
			return
		}
		_, _ = w.WriteString(miniRedisReply(args, user, pass, &authed))
		_ = w.Flush()
	}
}

func miniRedisReply(args []string, user, pass string, authed *bool) string {
	cmd := strings.ToUpper(args[0])
	if cmd == "AUTH" {
		if len(args) == 3 && args[1] == user && args[2] == pass {
			*authed = true
			return "+OK\r\n"
		}
		return "-WRONGPASS bad credentials\r\n"
	}
	if !*authed {
		return "-NOAUTH\r\n"
	}
	switch cmd {
	case "SELECT":
		return "+OK\r\n"
	case "PING":
		return "+PONG\r\n"
	default:
		return "-ERR unknown\r\n"
	}
}

func readMiniCmd(r *bufio.Reader) ([]string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	n, err := strconv.Atoi(strings.TrimPrefix(strings.TrimRight(line, "\r\n"), "*"))
	if err != nil {
		return nil, err
	}
	out := make([]string, n)
	for i := range n {
		hdr, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		sz, err := strconv.Atoi(strings.TrimPrefix(strings.TrimRight(hdr, "\r\n"), "$"))
		if err != nil {
			return nil, err
		}
		buf := make([]byte, sz+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		out[i] = string(buf[:sz])
	}
	return out, nil
}

func testSelfSignedTLS(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		}, &tls.Config{
			MinVersion: tls.VersionTLS13,
			RootCAs:    pool,
		}
}
