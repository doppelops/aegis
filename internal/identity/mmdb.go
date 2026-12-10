package identity

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"unicode"

	"github.com/oschwald/maxminddb-golang"
)

type mmdbHandle struct {
	mu      sync.RWMutex
	closed  bool
	asn     *maxminddb.Reader
	country *maxminddb.Reader
}

func openRegularMMDB(path string) (*maxminddb.Reader, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%q is not a regular file", path)
	}
	return maxminddb.Open(path)
}

func openMMDBBytes(data []byte) (*maxminddb.Reader, error) {
	r, err := maxminddb.FromBytes(data)
	if err != nil {
		return nil, err
	}
	// Sanity-check one lookup so truncated or malformed data trees are rejected before swapping in.
	var probe struct{}
	if err := r.Lookup(net.IPv4(1, 1, 1, 1), &probe); err != nil {
		_ = r.Close()
		return nil, fmt.Errorf("mmdb sanity lookup failed: %w", err)
	}
	return r, nil
}

func openMMDB(asnPath, countryPath string) (*mmdbHandle, error) {
	if asnPath == "" && countryPath == "" {
		return nil, nil
	}
	h := &mmdbHandle{}
	if asnPath != "" {
		r, err := openRegularMMDB(asnPath)
		if err != nil {
			return nil, fmt.Errorf("identity: open geoip_asn_mmdb %q: %w", asnPath, err)
		}
		h.asn = r
	}
	if countryPath != "" {
		r, err := openRegularMMDB(countryPath)
		if err != nil {
			if h.asn != nil {
				_ = h.asn.Close()
			}
			return nil, fmt.Errorf("identity: open geoip_country_mmdb %q: %w", countryPath, err)
		}
		h.country = r
	}
	return h, nil
}

func (h *mmdbHandle) lookup(ip netip.Addr, needASN, needCountry bool) (asn uint32, asnOrg, country string) {
	if h == nil || !ip.IsValid() || (!needASN && !needCountry) {
		return 0, "", ""
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.closed {
		return 0, "", ""
	}
	return lookupReaders(h.asn, h.country, ip, needASN, needCountry)
}

func lookupReaders(asnR, countryR *maxminddb.Reader, ip netip.Addr, needASN, needCountry bool) (asn uint32, asnOrg, country string) {
	if !ip.IsValid() || (asnR == nil && countryR == nil) || (!needASN && !needCountry) {
		return 0, "", ""
	}
	rawIP := net.IP(ip.AsSlice())
	if needASN && asnR != nil {
		asn, asnOrg = lookupASN(asnR, rawIP)
	}
	if needCountry {
		switch {
		case countryR != nil:
			country = lookupCountry(countryR, rawIP)
		case asnR != nil:
			// Support combined ASN+Country MMDBs (e.g. IPinfo Lite, IPLocate) loaded in the ASN slot.
			country = lookupCountry(asnR, rawIP)
		}
	}
	return asn, asnOrg, country
}

// lookupASN returns the network number and its owner's name. The name fields are decoded as any so
// a database that uses one of them for something else cannot fail the number lookup.
func lookupASN(r *maxminddb.Reader, rawIP net.IP) (uint32, string) {
	var rec struct {
		ASN     uint32 `maxminddb:"autonomous_system_number"`
		FlatASN any    `maxminddb:"asn"`
		Org     any    `maxminddb:"autonomous_system_organization"` // MaxMind, DB-IP, iptoasn
		ASName  any    `maxminddb:"as_name"`                        // IPinfo Lite
		FlatOrg any    `maxminddb:"org"`                            // IPLocate
		Name    any    `maxminddb:"name"`
	}
	if err := r.Lookup(rawIP, &rec); err != nil {
		return 0, ""
	}
	asn := rec.ASN
	if asn == 0 {
		asn = parseAnyASN(rec.FlatASN)
	}
	if asn == 0 {
		return 0, ""
	}
	for _, v := range []any{rec.Org, rec.ASName, rec.FlatOrg, rec.Name} {
		if s, ok := v.(string); ok {
			if s = cleanOrgName(s); s != "" {
				return asn, s
			}
		}
	}
	return asn, ""
}

const maxASNOrgBytes = 128

// cleanOrgName drops unprintable and invalid characters and bounds the length: the name ends up in
// logs, events, and the console.
func cleanOrgName(s string) string {
	s = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) || r == unicode.ReplacementChar {
			return -1
		}
		return r
	}, s)
	if s = strings.TrimSpace(s); len(s) > maxASNOrgBytes {
		s = strings.TrimSpace(strings.ToValidUTF8(s[:maxASNOrgBytes], ""))
	}
	return s
}

func parseAnyASN(v any) uint32 {
	switch x := v.(type) {
	case string:
		return parseASN(x)
	case uint64:
		if x <= mathMaxUint32 {
			return uint32(x)
		}
	case uint32:
		return x
	case int64:
		if x > 0 && x <= mathMaxUint32 {
			return uint32(x)
		}
	case int:
		if x > 0 && uint64(x) <= mathMaxUint32 {
			return uint32(x)
		}
	}
	return 0
}

const mathMaxUint32 = 1<<32 - 1

func lookupCountry(r *maxminddb.Reader, rawIP net.IP) string {
	var rec struct {
		Country struct {
			ISOCode string `maxminddb:"iso_code"`
		} `maxminddb:"country"`
		CountryCode string `maxminddb:"country_code"`
	}
	if err := r.Lookup(rawIP, &rec); err != nil {
		return ""
	}
	if code := parseCountry(rec.Country.ISOCode); code != "" {
		return code
	}
	return parseCountry(rec.CountryCode)
}

func (h *mmdbHandle) close() error {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil
	}
	h.closed = true
	var errs []error
	if h.asn != nil {
		errs = append(errs, h.asn.Close())
	}
	if h.country != nil {
		errs = append(errs, h.country.Close())
	}
	return errors.Join(errs...)
}
