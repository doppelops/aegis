package aegiscmd

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	defaultMTLSValidFor = 365 * 24 * time.Hour
	minMTLSValidFor     = time.Hour
	maxMTLSValidFor     = 10 * 365 * 24 * time.Hour
	caMinValidFor       = 10 * 365 * 24 * time.Hour
)

type mtlsBundle struct {
	caCert, caKey         []byte
	serverCert, serverKey []byte
	clientCert, clientKey []byte
}

func runMTLSKeygen(outDir, hostsCSV string, validFor time.Duration, force bool, stdout io.Writer) error {
	if outDir == "" {
		return errors.New("keygen: --mtls requires --out-dir")
	}
	if validFor < minMTLSValidFor || validFor > maxMTLSValidFor {
		return fmt.Errorf("keygen: --valid-for must be in [%s, %s]", minMTLSValidFor, maxMTLSValidFor)
	}
	dnsNames, ips, err := parseMTLSHosts(hostsCSV)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return fmt.Errorf("keygen: create --out-dir %q: %w", outDir, err)
	}
	bundle, err := generateMTLSBundle(dnsNames, ips, validFor, time.Now().UTC())
	if err != nil {
		return err
	}
	files := []struct {
		name string
		data []byte
	}{
		{"ca.crt", bundle.caCert},
		{"ca.key", bundle.caKey},
		{"server.crt", bundle.serverCert},
		{"server.key", bundle.serverKey},
		{"client.crt", bundle.clientCert},
		{"client.key", bundle.clientKey},
	}
	for _, f := range files {
		if err := writeSecretFile(filepath.Join(outDir, f.name), f.data, force); err != nil {
			return err
		}
	}
	_, err = fmt.Fprintf(stdout, "Generated P-384 admin mTLS bundle in %s (ca.crt, ca.key, server.crt, server.key, client.crt, client.key)\n", outDir)
	return err
}

func parseMTLSHosts(raw string) ([]string, []net.IP, error) {
	var dnsNames []string
	var ips []net.IP
	for part := range strings.SplitSeq(raw, ",") {
		host := strings.TrimSpace(part)
		if host == "" {
			continue
		}
		if addr, err := netip.ParseAddr(host); err == nil {
			if addr.Zone() != "" {
				return nil, nil, fmt.Errorf("keygen: --hosts IP %q must not include zone", host)
			}
			ips = append(ips, net.IP(addr.AsSlice()))
			continue
		}
		if strings.ContainsAny(host, " \t\r\n/:;\\") {
			return nil, nil, fmt.Errorf("keygen: invalid DNS host %q in --hosts", host)
		}
		dnsNames = append(dnsNames, host)
	}
	if len(dnsNames) == 0 && len(ips) == 0 {
		return nil, nil, errors.New("keygen: --hosts must include at least one DNS name or IP")
	}
	return dnsNames, ips, nil
}

func generateMTLSBundle(dnsNames []string, ips []net.IP, validFor time.Duration, now time.Time) (mtlsBundle, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return mtlsBundle{}, fmt.Errorf("keygen: generate CA key: %w", err)
	}
	caValid := max(validFor, caMinValidFor)
	caTmpl, err := newCertTemplate("aegis-admin-ca", now, caValid)
	if err != nil {
		return mtlsBundle{}, err
	}
	caTmpl.IsCA = true
	caTmpl.MaxPathLenZero = true
	caTmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return mtlsBundle{}, fmt.Errorf("keygen: sign CA cert: %w", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return mtlsBundle{}, fmt.Errorf("keygen: parse CA cert: %w", err)
	}
	caKeyPEM, err := marshalECKeyPEM(caKey)
	if err != nil {
		return mtlsBundle{}, err
	}
	srvCert, srvKey, err := issueLeafCert(caCert, caKey, "aegis-admin-server", x509.ExtKeyUsageServerAuth, dnsNames, ips, now, validFor)
	if err != nil {
		return mtlsBundle{}, err
	}
	cliCert, cliKey, err := issueLeafCert(caCert, caKey, "aegis-admin-client", x509.ExtKeyUsageClientAuth, nil, nil, now, validFor)
	if err != nil {
		return mtlsBundle{}, err
	}
	return mtlsBundle{
		caCert:     pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		caKey:      caKeyPEM,
		serverCert: srvCert,
		serverKey:  srvKey,
		clientCert: cliCert,
		clientKey:  cliKey,
	}, nil
}

func issueLeafCert(ca *x509.Certificate, caKey *ecdsa.PrivateKey, cn string, eku x509.ExtKeyUsage, dnsNames []string, ips []net.IP, now time.Time, validFor time.Duration) ([]byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("keygen: generate %s key: %w", cn, err)
	}
	tmpl, err := newCertTemplate(cn, now, validFor)
	if err != nil {
		return nil, nil, err
	}
	tmpl.KeyUsage = x509.KeyUsageDigitalSignature
	tmpl.ExtKeyUsage = []x509.ExtKeyUsage{eku}
	tmpl.DNSNames = dnsNames
	tmpl.IPAddresses = ips
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return nil, nil, fmt.Errorf("keygen: sign %s cert: %w", cn, err)
	}
	keyPEM, err := marshalECKeyPEM(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), keyPEM, nil
}

func newCertTemplate(cn string, now time.Time, validFor time.Duration) (*x509.Certificate, error) {
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, fmt.Errorf("keygen: serial entropy: %w", err)
	}
	return &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(validFor),
		BasicConstraintsValid: true,
	}, nil
}

func marshalECKeyPEM(key *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("keygen: marshal private key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}
