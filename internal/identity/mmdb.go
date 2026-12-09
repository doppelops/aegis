package identity

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"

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

func (h *mmdbHandle) lookup(ip netip.Addr, needASN, needCountry bool) (asn uint32, country string) {
	if h == nil || !ip.IsValid() || (!needASN && !needCountry) {
		return 0, ""
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.closed {
		return 0, ""
	}
	rawIP := net.IP(ip.AsSlice())
	if needASN && h.asn != nil {
		var rec struct {
			ASN uint32 `maxminddb:"autonomous_system_number"`
		}
		if err := h.asn.Lookup(rawIP, &rec); err == nil {
			asn = rec.ASN
		}
	}
	if needCountry && h.country != nil {
		var rec struct {
			Country struct {
				ISOCode string `maxminddb:"iso_code"`
			} `maxminddb:"country"`
		}
		if err := h.country.Lookup(rawIP, &rec); err == nil {
			country = parseCountry(rec.Country.ISOCode)
		}
	}
	return asn, country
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
