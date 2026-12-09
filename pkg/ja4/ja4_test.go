package ja4_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/pkg/ja4"
)

func ExampleFromClientHello() {
	chi := &tls.ClientHelloInfo{
		ServerName:        "example.com",
		SupportedVersions: []uint16{tls.VersionTLS13, tls.VersionTLS12},
		SupportedProtos:   []string{"h2", "http/1.1"},
		CipherSuites: []uint16{
			0x0a0a, // GREASE (filtered)
			0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030,
			0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
		},
		Extensions: []uint16{
			0x2a2a, // GREASE (filtered)
			0x0000, 0x0017, 0xff01, 0x000a, 0x000b, 0x0023, 0x0010, 0x0005,
			0x000d, 0x0012, 0x0033, 0x002d, 0x002b, 0x001b, 0x4469, 0x0015,
		},
		SignatureSchemes: []tls.SignatureScheme{
			0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
		},
	}
	fmt.Println(ja4.FromClientHello(chi))
	// Output: t13d1516h2_8daaf6152771_e5627efa2ab1
}

func TestFromClientHelloKnownVectors(t *testing.T) {
	if got := ja4.FromClientHello(nil); got != "" {
		t.Fatalf("FromClientHello(nil) = %q, want empty", got)
	}

	tests := []struct {
		name string
		chi  *tls.ClientHelloInfo
		want string
	}{
		{
			// Published FoxIO JA4 specification Chrome reference vector.
			name: "published FoxIO Chrome TLS 1.3 vector with GREASE",
			chi: &tls.ClientHelloInfo{
				ServerName:        "example.com",
				SupportedVersions: []uint16{0x0a0a, tls.VersionTLS13, tls.VersionTLS12},
				SupportedProtos:   []string{"h2", "http/1.1"},
				CipherSuites: []uint16{
					0x3a3a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030,
					0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
				},
				Extensions: []uint16{
					0x4a4a, 0x0000, 0x0017, 0xff01, 0x000a, 0x000b, 0x0023, 0x0010, 0x0005,
					0x000d, 0x0012, 0x0033, 0x002d, 0x002b, 0x001b, 0x4469, 0x0015, 0xeaea,
				},
				SignatureSchemes: []tls.SignatureScheme{
					0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
				},
			},
			want: "t13d1516h2_8daaf6152771_e5627efa2ab1",
		},
		{
			name: "IP literal with SNI extension 0x0000 still uses d per FoxIO spec",
			chi: &tls.ClientHelloInfo{
				ServerName:        "127.0.0.1",
				SupportedVersions: []uint16{tls.VersionTLS12},
				SupportedProtos:   []string{"http/1.1"},
				CipherSuites:      []uint16{0xc02f, 0xc02b},
				Extensions:        []uint16{0x0000, 0x0023, 0x000d},
				SignatureSchemes:  []tls.SignatureScheme{0x0804, 0x0403},
			},
			want: "t12d0203h1_b6f57f3be927_8a7576507d88",
		},
		{
			name: "no SNI extension uses i and no ALPN uses 00",
			chi: &tls.ClientHelloInfo{
				SupportedVersions: []uint16{tls.VersionTLS12},
				CipherSuites:      []uint16{0xc02f},
				Extensions:        []uint16{0x0017},
			},
			want: "t12i010100_f06271c2b022_1ca028f07214",
		},
		{
			name: "non-alphanumeric ALPN uses hex first and last chars",
			chi: &tls.ClientHelloInfo{
				ServerName:        "bot.example.test",
				SupportedVersions: []uint16{tls.VersionTLS13},
				SupportedProtos:   []string{"\xab\xcd"},
				CipherSuites:      []uint16{0x1301},
				Extensions:        []uint16{0x0000, 0x0010},
			},
			want: "t13d0102ad_0f2cb44170f4_000000000000",
		},
		{
			name: "single-character ALPN duplicates character",
			chi: &tls.ClientHelloInfo{
				SupportedVersions: []uint16{tls.VersionTLS13},
				SupportedProtos:   []string{"x"},
				Extensions:        []uint16{0x0000},
			},
			want: "t13d0001xx_000000000000_000000000000",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := ja4.FromClientHello(tc.chi); got != tc.want {
				t.Fatalf("FromClientHello() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestFromClientHelloClampsCountsAt99(t *testing.T) {
	ciphers := make([]uint16, 120)
	exts := make([]uint16, 110)
	for i := range ciphers {
		ciphers[i] = uint16(0x0100 + i)
	}
	exts[0] = 0x0000 // SNI extension present
	for i := 1; i < len(exts); i++ {
		exts[i] = uint16(0x0200 + i)
	}
	fp := ja4.FromClientHello(&tls.ClientHelloInfo{
		SupportedVersions: []uint16{tls.VersionTLS13},
		CipherSuites:      ciphers,
		Extensions:        exts,
	})
	if !strings.HasPrefix(fp, "t13d999900_") {
		t.Fatalf("expected 99-clamped counts prefix t13d999900_, got %q", fp)
	}
}

// TestFromClientHelloRawGREASEWireReplay feeds a synthetic TLS ClientHello containing GREASE
// ciphers, versions, and extensions into stdlib tls.Server to verify Go 1.26 ClientHelloInfo
// preserves GREASE values and FromClientHello filters them identically to the FoxIO spec.
func TestFromClientHelloRawGREASEWireReplay(t *testing.T) {
	rawHello := buildRawClientHelloWithGREASE()
	serverConn, clientConn := net.Pipe()
	defer func() { _ = serverConn.Close(); _ = clientConn.Close() }()

	gotCh := make(chan string, 1)
	srv := tls.Server(serverConn, &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{selfSignedCert(t)},
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			gotCh <- ja4.FromClientHello(chi)
			return nil, fmt.Errorf("stop after capture")
		},
	})
	hsErrCh := make(chan error, 1)
	go func() { hsErrCh <- srv.Handshake() }()

	_ = clientConn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := clientConn.Write(rawHello); err != nil {
		t.Fatalf("write raw ClientHello: %v", err)
	}
	var got string
	select {
	case got = <-gotCh:
	case err := <-hsErrCh:
		t.Fatalf("handshake aborted before ClientHello callback: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for ClientHello JA4 callback")
	}
	// Non-GREASE: version=13 (0x0304), SNI present (d), 2 ciphers (1301,1302), 4 exts (0000,000d,0010,002b), ALPN=h2.
	// Hash b: sha256("1301,1302")[:12], Hash c: sha256("000d,002b_0403,0804")[:12].
	want := "t13d0204h2_62ed6f6ca7ad_ef5f37ab036a"
	if got != want {
		t.Fatalf("raw GREASE ClientHello JA4 = %q, want %q", got, want)
	}
}

func TestFromClientHelloRealTLSHandshake(t *testing.T) {
	cert := selfSignedCert(t)
	capture := func(minVer, maxVer uint16, nextProtos []string) string {
		t.Helper()
		serverConn, clientConn := net.Pipe()
		defer func() { _ = serverConn.Close(); _ = clientConn.Close() }()

		fpCh := make(chan string, 1)
		srv := tls.Server(serverConn, &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"h2", "http/1.1"},
			GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
				fpCh <- ja4.FromClientHello(chi)
				return nil, nil
			},
		})
		errCh := make(chan error, 1)
		go func() { errCh <- srv.Handshake() }()

		cli := tls.Client(clientConn, &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // loopback test with ephemeral self-signed cert
			ServerName:         "example.test",
			MinVersion:         minVer,
			MaxVersion:         maxVer,
			NextProtos:         nextProtos,
		})
		if err := cli.Handshake(); err != nil {
			t.Fatalf("client handshake: %v", err)
		}
		if err := <-errCh; err != nil {
			t.Fatalf("server handshake: %v", err)
		}
		return <-fpCh
	}

	fp13a := capture(tls.VersionTLS13, tls.VersionTLS13, []string{"h2"})
	fp13b := capture(tls.VersionTLS13, tls.VersionTLS13, []string{"h2"})
	fp12 := capture(tls.VersionTLS12, tls.VersionTLS12, []string{"http/1.1"})

	if fp13a != fp13b {
		t.Fatalf("identical TLS 1.3 clients produced different JA4: %q vs %q", fp13a, fp13b)
	}
	if !strings.HasPrefix(fp13a, "t13d") || !strings.Contains(fp13a, "h2_") {
		t.Fatalf("unexpected TLS 1.3 JA4: %q", fp13a)
	}
	if !strings.HasPrefix(fp12, "t12d") || !strings.Contains(fp12, "h1_") {
		t.Fatalf("unexpected TLS 1.2 JA4: %q", fp12)
	}
	if fp13a == fp12 {
		t.Fatalf("TLS 1.3 and TLS 1.2 clients produced identical JA4: %q", fp13a)
	}
}

func buildRawClientHelloWithGREASE() []byte {
	ext := func(typ uint16, body []byte) []byte {
		b := make([]byte, 4+len(body))
		binary.BigEndian.PutUint16(b[0:2], typ)
		binary.BigEndian.PutUint16(b[2:4], uint16(len(body))) //nolint:gosec // tiny static test payload
		copy(b[4:], body)
		return b
	}
	host := []byte("example.test")
	sniBody := make([]byte, 5+len(host))
	binary.BigEndian.PutUint16(sniBody[0:2], uint16(3+len(host))) //nolint:gosec // tiny static host
	sniBody[2] = 0x00
	binary.BigEndian.PutUint16(sniBody[3:5], uint16(len(host))) //nolint:gosec // tiny static host
	copy(sniBody[5:], host)

	var exts []byte
	exts = append(exts, ext(0x2a2a, nil)...)                                            // GREASE ext
	exts = append(exts, ext(0x0000, sniBody)...)                                        // SNI
	exts = append(exts, ext(0x0010, []byte{0x00, 0x03, 0x02, 'h', '2'})...)             // ALPN h2
	exts = append(exts, ext(0x002b, []byte{0x06, 0x1a, 0x1a, 0x03, 0x04, 0x03, 0x03})...) // supported_versions (GREASE + 1.3 + 1.2)
	exts = append(exts, ext(0x000d, []byte{0x00, 0x04, 0x04, 0x03, 0x08, 0x04})...)     // signature_algorithms (0403, 0804)

	var body []byte
	body = append(body, 0x03, 0x03)            // legacy_version TLS 1.2
	body = append(body, make([]byte, 32)...)   // random
	body = append(body, 0x00)                  // session_id len
	body = append(body, 0x00, 0x06)            // cipher_suites len (3 suites)
	body = append(body, 0x0a, 0x0a)            // GREASE cipher
	body = append(body, 0x13, 0x02, 0x13, 0x01) // TLS_AES_256_GCM_SHA384, TLS_AES_128_GCM_SHA256
	body = append(body, 0x01, 0x00)            // compression_methods: null
	extLen := make([]byte, 2)
	binary.BigEndian.PutUint16(extLen, uint16(len(exts))) //nolint:gosec // tiny static payload
	body = append(body, extLen...)
	body = append(body, exts...)

	hs := make([]byte, 4+len(body))
	hs[0] = 0x01 // ClientHello
	hs[1], hs[2], hs[3] = byte((len(body)>>16)&0xff), byte((len(body)>>8)&0xff), byte(len(body)&0xff)
	copy(hs[4:], body)

	rec := make([]byte, 5+len(hs))
	rec[0], rec[1], rec[2] = 0x16, 0x03, 0x01 // Handshake record, TLS 1.0 record version
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs))) //nolint:gosec // tiny static record
	copy(rec[5:], hs)
	return rec
}

func selfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "ja4-test"},
		DNSNames:     []string{"example.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}
