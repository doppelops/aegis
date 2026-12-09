// Package redis provides a zero-dependency pure-Go Redis/Valkey engine.StateStore
// with a bounded local MemoryStore mirror, HSCAN reconciliation, and graceful fallback (ADR-0010).
package redis

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
)

const (
	maxRESPDepth      = 4
	maxRESPLineBytes  = 64 << 10 // 64 KiB cap on any single RESP line
	maxRESPBulkBytes  = 64 << 10 // 64 KiB cap on any single bulk string payload
	maxRESPArrayLen   = 10_000   // whole-frame element cap across nested arrays
	maxRESPFrameBytes = 4 << 20  // 4 MiB whole-frame payload cap
)

type respValue struct {
	kind  byte // '+', '-', ':', '$', '*'
	str   string
	num   int64
	null  bool
	array []respValue
}

type respBudget struct {
	elems int
	bytes int
}

func (b *respBudget) takeElem() error {
	if b.elems <= 0 {
		return errors.New("redis: RESP element budget exceeded")
	}
	b.elems--
	return nil
}

func (b *respBudget) takeBytes(n int) error {
	if n < 0 || n > b.bytes {
		return errors.New("redis: RESP frame byte budget exceeded")
	}
	b.bytes -= n
	return nil
}

func writeCommand(w *bufio.Writer, args ...string) error {
	if _, err := fmt.Fprintf(w, "*%d\r\n", len(args)); err != nil {
		return err
	}
	for _, a := range args {
		if _, err := fmt.Fprintf(w, "$%d\r\n%s\r\n", len(a), a); err != nil {
			return err
		}
	}
	return w.Flush()
}

func readValue(r *bufio.Reader) (respValue, error) {
	b := respBudget{elems: maxRESPArrayLen, bytes: maxRESPFrameBytes}
	return readValueDepth(r, 0, &b)
}

func readValueDepth(r *bufio.Reader, depth int, b *respBudget) (respValue, error) {
	if depth > maxRESPDepth {
		return respValue{}, errors.New("redis: RESP nesting depth exceeded")
	}
	if err := b.takeElem(); err != nil {
		return respValue{}, err
	}
	line, err := readLineBounded(r)
	if err != nil {
		return respValue{}, err
	}
	if len(line) == 0 {
		return respValue{}, errors.New("redis: empty RESP frame")
	}
	kind, rest := line[0], string(line[1:])
	switch kind {
	case '+', '-':
		if err := b.takeBytes(len(rest)); err != nil {
			return respValue{}, err
		}
		return respValue{kind: kind, str: rest}, nil
	case ':':
		n, err := strconv.ParseInt(rest, 10, 64)
		if err != nil {
			return respValue{}, fmt.Errorf("redis: invalid integer %q", rest)
		}
		return respValue{kind: ':', num: n}, nil
	case '$':
		return readBulkString(r, rest, b)
	case '*':
		return readArray(r, rest, depth+1, b)
	default:
		return respValue{}, fmt.Errorf("redis: unexpected RESP prefix %q", kind)
	}
}

func readBulkString(r *bufio.Reader, lenStr string, b *respBudget) (respValue, error) {
	n, err := parseRESPLen(lenStr, maxRESPBulkBytes)
	if err != nil {
		return respValue{}, err
	}
	if n == -1 {
		return respValue{kind: '$', null: true}, nil
	}
	if err := b.takeBytes(n); err != nil {
		return respValue{}, err
	}
	buf := make([]byte, n+2)
	if _, err := io.ReadFull(r, buf); err != nil {
		return respValue{}, err
	}
	if buf[n] != '\r' || buf[n+1] != '\n' {
		return respValue{}, errors.New("redis: bulk string missing CRLF terminator")
	}
	return respValue{kind: '$', str: string(buf[:n])}, nil
}

func readArray(r *bufio.Reader, lenStr string, nextDepth int, b *respBudget) (respValue, error) {
	n, err := parseRESPLen(lenStr, maxRESPArrayLen)
	if err != nil {
		return respValue{}, err
	}
	if n == -1 {
		return respValue{kind: '*', null: true}, nil
	}
	if n > b.elems {
		return respValue{}, errors.New("redis: RESP array exceeds remaining element budget")
	}
	items := make([]respValue, 0, min(n, 64))
	for range n {
		v, err := readValueDepth(r, nextDepth, b)
		if err != nil {
			return respValue{}, err
		}
		items = append(items, v)
	}
	return respValue{kind: '*', array: items}, nil
}

func parseRESPLen(s string, maxVal int) (int, error) {
	if s == "-1" {
		return -1, nil
	}
	if s == "" || s[0] < '0' || s[0] > '9' {
		return 0, fmt.Errorf("redis: invalid RESP length %q", s)
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || n > maxVal {
		return 0, fmt.Errorf("redis: RESP length %q out of bounds", s)
	}
	return n, nil
}

// readLineBounded strictly reads a CRLF-terminated RESP2 line capped at maxRESPLineBytes,
// rejecting EOF-truncated lines, bare LF, and embedded CR bytes.
func readLineBounded(r *bufio.Reader) ([]byte, error) {
	var out []byte
	for {
		frag, err := r.ReadSlice('\n')
		if len(out)+len(frag) > maxRESPLineBytes {
			return nil, errors.New("redis: RESP line exceeds cap")
		}
		out = append(out, frag...)
		if err == nil {
			if len(out) < 2 || out[len(out)-2] != '\r' {
				return nil, errors.New("redis: RESP line missing CRLF")
			}
			body := out[:len(out)-2]
			if bytes.IndexByte(body, '\r') >= 0 {
				return nil, errors.New("redis: RESP line contains bare CR")
			}
			return body, nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return nil, err
		}
	}
}
