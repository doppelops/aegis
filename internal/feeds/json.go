package feeds

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"

	"github.com/doppelops/aegis/internal/config"
)

func normalizeFeedFormat(format string) (string, error) {
	switch format {
	case "", "cidr":
		return "cidr", nil
	case "json":
		return "json", nil
	default:
		return "", fmt.Errorf("unsupported feed format %q", format)
	}
}

// ParseJSONPrefixes streams cloud/crawler JSON prefix lists (Google/OpenAI, AWS/GCP, Cloudflare, or plain arrays)
// with bounded payload size, entry cap, strict schema validation, and broad-prefix guardrails.
func ParseJSONPrefixes(r io.Reader) ([]netip.Prefix, error) {
	lr := &io.LimitedReader{R: r, N: maxFeedFileBytes + 1}
	br := bufio.NewReader(lr)
	if bom, err := br.Peek(3); err == nil && bytes.Equal(bom, []byte{0xef, 0xbb, 0xbf}) {
		_, _ = br.Discard(3)
	}
	p := &jsonStreamParser{dec: json.NewDecoder(br), lr: lr, maxEntries: defaultMaxEntries}
	if err := p.parse(); err != nil {
		return nil, err
	}
	return p.out, nil
}

type jsonStreamParser struct {
	dec        *json.Decoder
	lr         *io.LimitedReader
	out        []netip.Prefix
	maxEntries int
}

func (p *jsonStreamParser) sizeErr(fallback error) error {
	if p.lr.N == 0 {
		return fmt.Errorf("json feed exceeds %d-byte limit", maxFeedFileBytes)
	}
	return fallback
}

func (p *jsonStreamParser) parse() error {
	tok, err := p.dec.Token()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return p.sizeErr(errors.New("empty json feed"))
		}
		return p.sizeErr(errors.New("decode json feed failed"))
	}
	switch tok {
	case json.Delim('['):
		err = p.parseStringArray()
	case json.Delim('{'):
		err = p.parseRootObject()
	default:
		return errors.New("json feed must be a JSON array or object")
	}
	if err != nil {
		return p.sizeErr(err)
	}
	if _, err := p.dec.Token(); !errors.Is(err, io.EOF) {
		return p.sizeErr(errors.New("json feed contains trailing data"))
	}
	if p.lr.N == 0 {
		return fmt.Errorf("json feed exceeds %d-byte limit", maxFeedFileBytes)
	}
	return nil
}

func (p *jsonStreamParser) addCIDR(raw string) error {
	if len(p.out) >= p.maxEntries {
		return ErrFeedLimit
	}
	pfx, err := config.ParseFeedPrefix(raw)
	if err != nil {
		if errors.Is(err, config.ErrBroadPrefix) {
			return err
		}
		// Never echo untrusted payload/file strings into logs.
		return errors.New("json feed contains invalid IP or CIDR")
	}
	p.out = append(p.out, pfx)
	return nil
}

func (p *jsonStreamParser) parseStringArray() error {
	for p.dec.More() {
		tok, err := p.dec.Token()
		if err != nil {
			return errors.New("decode json array feed failed")
		}
		s, ok := tok.(string)
		if tok == nil || (ok && s == "") {
			return errors.New("json feed contains null or empty CIDR entry")
		}
		if !ok {
			return errors.New("decode json array feed failed")
		}
		if err := p.addCIDR(s); err != nil {
			return err
		}
	}
	return p.expectDelim(']')
}

func (p *jsonStreamParser) parseRootObject() error {
	var hasSchema, successFalse bool
	for p.dec.More() {
		key, err := p.readKey()
		if err != nil {
			return err
		}
		matched, failed, err := p.parseRootField(key)
		if err != nil {
			return err
		}
		hasSchema = hasSchema || matched
		successFalse = successFalse || failed
	}
	if err := p.expectDelim('}'); err != nil {
		return err
	}
	if successFalse {
		return errors.New("json feed reported success=false")
	}
	if !hasSchema {
		return errors.New("json feed missing recognized prefix fields")
	}
	return nil
}

func (p *jsonStreamParser) parseRootField(key string) (hasSchema, successFalse bool, err error) {
	switch key {
	case "success":
		tok, err := p.dec.Token()
		if err != nil {
			return false, false, errors.New("decode json object feed failed")
		}
		if tok == nil {
			return false, false, nil
		}
		b, ok := tok.(bool)
		if !ok {
			return false, false, errors.New("decode json object feed failed")
		}
		return false, !b, nil
	case "prefixes":
		return p.parseOptionalPrefixArray(false)
	case "ipv6_prefixes":
		return p.parseOptionalPrefixArray(true)
	case "result":
		ok, err := p.parseOptionalResult()
		return ok, false, err
	default:
		return false, false, p.skipValue()
	}
}

func (p *jsonStreamParser) parseOptionalPrefixArray(v6Only bool) (bool, bool, error) {
	tok, err := p.dec.Token()
	if err != nil {
		return false, false, errors.New("decode json object feed failed")
	}
	if tok == nil {
		return false, false, nil
	}
	if tok != json.Delim('[') {
		return false, false, errors.New("decode json object feed failed")
	}
	if err := p.parsePrefixObjArray(v6Only); err != nil {
		return false, false, err
	}
	return true, false, nil
}

func (p *jsonStreamParser) parsePrefixObjArray(v6Only bool) error {
	for p.dec.More() {
		tok, err := p.dec.Token()
		if err != nil || tok != json.Delim('{') {
			return errors.New("json feed contains null or non-object prefix entry")
		}
		if err := p.parsePrefixObject(v6Only); err != nil {
			return err
		}
	}
	return p.expectDelim(']')
}

func (p *jsonStreamParser) readNonEmptyString() (string, error) {
	tok, err := p.dec.Token()
	if err != nil {
		return "", errors.New("decode json object feed failed")
	}
	s, ok := tok.(string)
	if !ok || s == "" {
		return "", errors.New("json feed contains null or empty CIDR entry")
	}
	return s, nil
}

func (p *jsonStreamParser) parsePrefixObject(v6Only bool) error {
	found := 0
	for p.dec.More() {
		key, err := p.readKey()
		if err != nil {
			return err
		}
		if !isPrefixKey(key, v6Only) {
			if err := p.skipValue(); err != nil {
				return err
			}
			continue
		}
		s, err := p.readNonEmptyString()
		if err != nil {
			return err
		}
		if err := p.addCIDR(s); err != nil {
			return err
		}
		found++
	}
	if err := p.expectDelim('}'); err != nil {
		return err
	}
	if found == 0 {
		return errors.New("json feed prefix object missing CIDR field")
	}
	return nil
}

func isPrefixKey(key string, v6Only bool) bool {
	if v6Only {
		return key == "ipv6_prefix"
	}
	return key == "ipv4Prefix" || key == "ipv6Prefix" || key == "ip_prefix"
}

func (p *jsonStreamParser) parseOptionalStringArray() (bool, error) {
	valTok, err := p.dec.Token()
	if err != nil {
		return false, errors.New("decode json object feed failed")
	}
	if valTok == nil {
		return false, nil
	}
	if valTok != json.Delim('[') {
		return false, errors.New("decode json object feed failed")
	}
	return true, p.parseStringArray()
}

func (p *jsonStreamParser) parseResultField(key string) (bool, error) {
	if key != "ipv4_cidrs" && key != "ipv6_cidrs" {
		return false, p.skipValue()
	}
	return p.parseOptionalStringArray()
}

func (p *jsonStreamParser) parseOptionalResult() (bool, error) {
	tok, err := p.dec.Token()
	if err != nil || (tok != nil && tok != json.Delim('{')) {
		return false, errors.New("decode json object feed failed")
	}
	if tok == nil {
		return false, nil
	}
	hasSchema := false
	for p.dec.More() {
		key, err := p.readKey()
		if err != nil {
			return false, err
		}
		ok, err := p.parseResultField(key)
		if err != nil {
			return false, err
		}
		hasSchema = hasSchema || ok
	}
	return hasSchema, p.expectDelim('}')
}

func (p *jsonStreamParser) readKey() (string, error) {
	tok, err := p.dec.Token()
	if err != nil {
		return "", errors.New("decode json object feed failed")
	}
	key, ok := tok.(string)
	if !ok {
		return "", errors.New("decode json object feed failed")
	}
	return key, nil
}

func (p *jsonStreamParser) expectDelim(want json.Delim) error {
	tok, err := p.dec.Token()
	if err != nil || tok != want {
		return errors.New("decode json feed failed")
	}
	return nil
}

func (p *jsonStreamParser) skipValue() error {
	tok, err := p.dec.Token()
	if err != nil {
		return errors.New("decode json feed failed")
	}
	d, ok := tok.(json.Delim)
	if !ok || (d != '{' && d != '[') {
		return nil
	}
	for depth := 1; depth > 0; {
		next, err := p.dec.Token()
		if err != nil {
			return errors.New("decode json feed failed")
		}
		if nd, ok := next.(json.Delim); ok {
			switch nd {
			case '{', '[':
				depth++
			case '}', ']':
				depth--
			}
		}
	}
	return nil
}
