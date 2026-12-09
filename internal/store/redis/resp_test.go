package redis

import (
	"bufio"
	"bytes"
	"strings"
	"testing"
)

func TestRESPRoundTripAndBounds(t *testing.T) {
	var buf bytes.Buffer
	w := bufio.NewWriter(&buf)
	if err := writeCommand(w, "HSET", "aegis:decisions:v1", "ip\x00198.51.100.7", `{"action":"deny"}`); err != nil {
		t.Fatalf("writeCommand: %v", err)
	}
	v, err := readValue(bufio.NewReader(&buf))
	if err != nil {
		t.Fatalf("readValue: %v", err)
	}
	if v.kind != '*' || len(v.array) != 4 || v.array[0].str != "HSET" || v.array[2].str != "ip\x00198.51.100.7" {
		t.Fatalf("unexpected decoded command: %+v", v)
	}

	// Reject malformed framing, truncated EOF lines, bare LF/CR, nested array bombs, oversized lengths.
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"oversized bulk", "$999999\r\nabc\r\n"},
		{"oversized array", "*999999\r\n"},
		{"nested array bomb", "*2\r\n*6000\r\n" + strings.Repeat("+a\r\n", 6000) + "*6000\r\n"},
		{"deep nesting", "*1\r\n*1\r\n*1\r\n*1\r\n*1\r\n*1\r\n+OK\r\n"},
		{"missing bulk CRLF", "$3\r\nabcXX"},
		{"truncated EOF line", "+OK"},
		{"bare LF", "+OK\n"},
		{"embedded CR", "+O\rK\r\n"},
		{"plus length", "$+3\r\nabc\r\n"},
		{"negative zero length", "$-0\r\n"},
		{"invalid prefix", "?weird\r\n"},
	} {
		if _, err := readValue(bufio.NewReader(strings.NewReader(tc.raw))); err == nil {
			t.Errorf("%s: expected error, got nil", tc.name)
		}
	}
}

func FuzzParseRESP(f *testing.F) {
	f.Add("+OK\r\n")
	f.Add("-ERR wrongpass\r\n")
	f.Add(":42\r\n")
	f.Add("$-1\r\n")
	f.Add("$5\r\nhello\r\n")
	f.Add("*2\r\n$1\r\n0\r\n*0\r\n")
	f.Add("+OK")
	f.Add("+OK\n")
	f.Fuzz(func(_ *testing.T, input string) {
		_, _ = readValue(bufio.NewReader(strings.NewReader(input)))
	})
}
