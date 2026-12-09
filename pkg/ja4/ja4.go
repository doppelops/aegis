// Package ja4 computes FoxIO JA4 TLS client fingerprints from Go stdlib *tls.ClientHelloInfo (ADR-0007).
package ja4

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"slices"
)

const (
	extSNI   uint16 = 0x0000
	extALPN  uint16 = 0x0010
	hexChars        = "0123456789abcdef"
)

// FromClientHello computes the JA4 fingerprint string (a_b_c) from a stdlib ClientHelloInfo.
// Returns "" if chi is nil.
func FromClientHello(chi *tls.ClientHelloInfo) string {
	if chi == nil {
		return ""
	}
	ciphers := filterGREASEUint16(chi.CipherSuites)
	exts := filterGREASEUint16(chi.Extensions)

	// Per the FoxIO JA4 spec, 'd' indicates SNI extension (0x0000) presence and 'i' its absence.
	sni := "i"
	if slices.Contains(exts, extSNI) {
		sni = "d"
	}
	partA := fmt.Sprintf("t%s%s%02d%02d%s",
		maxTLSVersion(chi.SupportedVersions),
		sni,
		min(len(ciphers), 99),
		min(len(exts), 99),
		alpnCode(chi.SupportedProtos),
	)
	return partA + "_" + hashCiphers(ciphers) + "_" + hashExtensionsAndSigs(exts, chi.SignatureSchemes)
}

// isGREASE returns true for RFC 8701 GREASE values (0x0a0a, 0x1a1a, ..., 0xfafa).
func isGREASE(v uint16) bool {
	return (v&0x0f0f) == 0x0a0a && (v>>8) == (v&0xff)
}

func filterGREASEUint16(in []uint16) []uint16 {
	out := make([]uint16, 0, len(in))
	for _, v := range in {
		if !isGREASE(v) {
			out = append(out, v)
		}
	}
	return out
}

func maxTLSVersion(versions []uint16) string {
	var best uint16
	for _, v := range versions {
		if !isGREASE(v) && v > best {
			best = v
		}
	}
	switch best {
	case tls.VersionTLS13:
		return "13"
	case tls.VersionTLS12:
		return "12"
	case tls.VersionTLS11:
		return "11"
	case tls.VersionTLS10:
		return "10"
	case 0x0300:
		return "s3"
	case 0x0002:
		return "s2"
	default:
		return "00"
	}
}

func alpnCode(protos []string) string {
	if len(protos) == 0 || protos[0] == "" {
		return "00"
	}
	first := protos[0]
	a, b := first[0], first[len(first)-1]
	if isASCIIAlnum(a) && isASCIIAlnum(b) {
		return string([]byte{a, b})
	}
	hx := hex.EncodeToString([]byte(first))
	return string([]byte{hx[0], hx[len(hx)-1]})
}

func isASCIIAlnum(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

func hashCiphers(ciphers []uint16) string {
	if len(ciphers) == 0 {
		return "000000000000"
	}
	slices.Sort(ciphers)
	return shortSHA256(appendHexUint16(nil, ciphers))
}

func hashExtensionsAndSigs(exts []uint16, sigs []tls.SignatureScheme) string {
	filteredExts := make([]uint16, 0, len(exts))
	for _, e := range exts {
		if e != extSNI && e != extALPN {
			filteredExts = append(filteredExts, e)
		}
	}
	slices.Sort(filteredExts)

	filteredSigs := make([]uint16, 0, len(sigs))
	for _, s := range sigs {
		v := uint16(s)
		if !isGREASE(v) {
			filteredSigs = append(filteredSigs, v)
		}
	}
	if len(filteredExts) == 0 && len(filteredSigs) == 0 {
		return "000000000000"
	}
	buf := appendHexUint16(make([]byte, 0, len(filteredExts)*5+len(filteredSigs)*5), filteredExts)
	if len(filteredSigs) > 0 {
		buf = append(buf, '_')
		buf = appendHexUint16(buf, filteredSigs)
	}
	return shortSHA256(buf)
}

func appendHexUint16(dst []byte, vals []uint16) []byte {
	for i, v := range vals {
		if i > 0 {
			dst = append(dst, ',')
		}
		dst = append(dst, hexChars[v>>12], hexChars[(v>>8)&0xf], hexChars[(v>>4)&0xf], hexChars[v&0xf])
	}
	return dst
}

func shortSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:6])
}
