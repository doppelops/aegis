// Package crowdsec polls the CrowdSec Local API (LAPI) decision stream off the hot path
// and exposes cached IP/CIDR ban and captcha decisions as a lock-free SignalProvider.
package crowdsec

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/feeds"
)

const (
	maxStreamBytes       = 16 << 20
	maxCrowdSecDecisions = 100_000
	maxDecisionTTL       = 30 * 24 * time.Hour
)

// Decision represents a normalized IP/CIDR CrowdSec decision parsed from /v1/decisions/stream.
type Decision struct {
	Prefix   netip.Prefix
	Kind     feeds.KindMask
	Duration time.Duration
}

// StreamDelta holds normalized new and deleted decisions from one /v1/decisions/stream poll.
type StreamDelta struct {
	New     []Decision
	Deleted []Decision
}

type rawDecision struct {
	Type     string `json:"type"`
	Scope    string `json:"scope"`
	Value    string `json:"value"`
	Duration string `json:"duration"`
}

// ParseStreamResponse streams a CrowdSec LAPI /v1/decisions/stream JSON payload with bounded memory and item caps.
func ParseStreamResponse(r io.Reader) (StreamDelta, error) {
	lr := &io.LimitedReader{R: r, N: maxStreamBytes + 1}
	br := bufio.NewReader(lr)
	if bom, err := br.Peek(3); err == nil && bytes.Equal(bom, []byte{0xef, 0xbb, 0xbf}) {
		_, _ = br.Discard(3)
	}
	dec := json.NewDecoder(br)
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return StreamDelta{}, streamErr(lr, errors.New("crowdsec: expected JSON object"))
	}
	delta, hasField, err := parseStreamObject(dec)
	if err != nil {
		return StreamDelta{}, streamErr(lr, err)
	}
	if !hasField {
		return StreamDelta{}, errors.New("crowdsec: response missing new/deleted fields")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return StreamDelta{}, streamErr(lr, errors.New("crowdsec: trailing data after JSON object"))
	}
	if lr.N == 0 {
		return StreamDelta{}, fmt.Errorf("crowdsec: stream exceeds %d-byte limit", maxStreamBytes)
	}
	return delta, nil
}

func streamErr(lr *io.LimitedReader, fallback error) error {
	if lr.N == 0 {
		return fmt.Errorf("crowdsec: stream exceeds %d-byte limit", maxStreamBytes)
	}
	return fallback
}

func parseStreamObject(dec *json.Decoder) (StreamDelta, bool, error) {
	var delta StreamDelta
	var hasField bool
	total := 0
	for dec.More() {
		keyTok, err := dec.Token()
		key, ok := keyTok.(string)
		if err != nil || !ok {
			return StreamDelta{}, false, errors.New("crowdsec: invalid JSON key")
		}
		matched, err := parseStreamField(dec, key, &delta, &total)
		if err != nil {
			return StreamDelta{}, false, err
		}
		hasField = hasField || matched
	}
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('}') {
		return StreamDelta{}, false, errors.New("crowdsec: unclosed JSON object")
	}
	return delta, hasField, nil
}

func parseStreamField(dec *json.Decoder, key string, delta *StreamDelta, total *int) (bool, error) {
	switch key {
	case "new":
		items, err := parseDecisionArray(dec, false, total)
		delta.New = append(delta.New, items...)
		return true, err
	case "deleted":
		items, err := parseDecisionArray(dec, true, total)
		delta.Deleted = append(delta.Deleted, items...)
		return true, err
	default:
		return false, skipJSONValue(dec)
	}
}

func parseDecisionArray(dec *json.Decoder, isDeleted bool, total *int) ([]Decision, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, errors.New("crowdsec: invalid decision list")
	}
	if tok == nil {
		return nil, nil
	}
	if tok != json.Delim('[') {
		return nil, errors.New("crowdsec: expected decision array or null")
	}
	var out []Decision
	for dec.More() {
		if *total >= maxCrowdSecDecisions {
			return nil, fmt.Errorf("crowdsec: stream exceeds %d-decision cap", maxCrowdSecDecisions)
		}
		*total++
		var raw rawDecision
		if err := dec.Decode(&raw); err != nil {
			return nil, errors.New("crowdsec: invalid decision object")
		}
		if d, ok := normalizeDecision(raw, isDeleted); ok {
			out = append(out, d)
		}
	}
	if end, err := dec.Token(); err != nil || end != json.Delim(']') {
		return nil, errors.New("crowdsec: unclosed decision array")
	}
	return out, nil
}

func normalizeDecision(raw rawDecision, isDeleted bool) (Decision, bool) {
	scope := strings.ToLower(strings.TrimSpace(raw.Scope))
	if scope != "ip" && scope != "range" {
		return Decision{}, false
	}
	var kind feeds.KindMask
	switch strings.ToLower(strings.TrimSpace(raw.Type)) {
	case "ban":
		kind = feeds.KindBlocklist
	case "captcha":
		kind = feeds.KindChallengelist
	default:
		return Decision{}, false
	}
	pfx, err := config.ParseFeedPrefix(strings.TrimSpace(raw.Value))
	if err != nil {
		return Decision{}, false
	}
	if isDeleted {
		return Decision{Prefix: pfx, Kind: kind}, true
	}
	dur, err := time.ParseDuration(strings.TrimSpace(raw.Duration))
	if err != nil || dur <= 0 {
		return Decision{}, false
	}
	if dur > maxDecisionTTL {
		dur = maxDecisionTTL
	}
	return Decision{Prefix: pfx, Kind: kind, Duration: dur}, true
}

func skipJSONValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return errors.New("crowdsec: invalid JSON value")
	}
	d, ok := tok.(json.Delim)
	if !ok || (d != '{' && d != '[') {
		return nil
	}
	for depth := 1; depth > 0; {
		next, err := dec.Token()
		if err != nil {
			return errors.New("crowdsec: invalid nested JSON value")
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
