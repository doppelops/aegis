package challenge_test

import (
	"bytes"
	"encoding/binary"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

// seededTestStep is a seeded code step, as a plugin could register one: its code is the seed's first
// six bytes as digits, its recording a WAV whose data is the code. drift makes NewAudio disagree.
type seededTestStep struct {
	drift          atomic.Bool
	entered, gate  chan struct{}
	visual, audios atomic.Int32
}

var seeded = &seededTestStep{}

func init() { engine.RegisterChallengeStep(seeded) }

func (*seededTestStep) Name() string              { return "seeded-test" }
func (*seededTestStep) Normalize(s string) string { return strings.TrimSpace(s) }
func (*seededTestStep) New(engine.RequestMeta) (engine.StepInstance, error) {
	panic("a seeded step's New is never called by the code page")
}

func seededCode(seed [32]byte) string {
	code := make([]byte, 6)
	for i := range code {
		code[i] = '0' + seed[i]%10
	}
	return string(code)
}

func (s *seededTestStep) NewVisual(_ engine.RequestMeta, seed [32]byte) (engine.StepInstance, error) {
	s.visual.Add(1)
	return engine.StepInstance{Answer: seededCode(seed), Page: engine.StepPage{Prompt: "Type the code.", Audio: []byte("ignored"), MaxLen: 8}}, nil
}

func (s *seededTestStep) NewAudio(_ engine.RequestMeta, seed [32]byte) (string, []byte, error) {
	s.audios.Add(1)
	if g := s.gate; g != nil {
		s.entered <- struct{}{}
		<-g
	}
	code := seededCode(seed)
	if s.drift.Load() {
		code = "000000"
	}
	return code, testWAV(code), nil
}

// testWAV is a WAV file whose sound data is text.
func testWAV(text string) []byte {
	var b bytes.Buffer
	b.WriteString("RIFF")
	_ = binary.Write(&b, binary.LittleEndian, uint32(36+len(text))) //nolint:gosec // G115: a few bytes of test text
	b.WriteString("WAVEfmt ")
	for _, v := range []any{uint32(16), uint16(1), uint16(1), uint32(8000), uint32(8000), uint16(1), uint16(8)} {
		_ = binary.Write(&b, binary.LittleEndian, v)
	}
	b.WriteString("data")
	_ = binary.Write(&b, binary.LittleEndian, uint32(len(text))) //nolint:gosec // G115: a few bytes of test text
	b.WriteString(text)
	return b.Bytes()
}

var audioSrcRe = regexp.MustCompile(`<audio[^>]* src="([^"]+)"`)

// seededPage opens a seeded step's code page and returns its answer form and recording address.
func seededPage(t *testing.T, h harness, next string) (url.Values, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	if res := h.chal.Verify(rec, httptest.NewRequest(http.MethodGet, next, nil), strongMeta); !res.Page {
		t.Fatalf("code page = %d %+v", rec.Code, res)
	}
	body := rec.Body.String()
	tok, src := codeTokenRe.FindStringSubmatch(body), audioSrcRe.FindStringSubmatch(body)
	if tok == nil || src == nil || strings.Contains(body, "data:audio") {
		t.Fatalf("code page: token %v, audio %v, inline audio %v", tok != nil, src, strings.Contains(body, "data:audio"))
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "media-src 'self'") || strings.Contains(csp, "media-src data:") {
		t.Fatalf("CSP = %q", csp)
	}
	return url.Values{"token": {html.UnescapeString(tok[1])}}, html.UnescapeString(src[1])
}

func fetchAudio(h harness, src string, meta engine.RequestMeta, header ...string) (*httptest.ResponseRecorder, engine.VerifyResult) {
	req := httptest.NewRequest(http.MethodGet, src, nil)
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	rec := httptest.NewRecorder()
	return rec, h.chal.Verify(rec, req, meta)
}

// checkAudio fetches a recording: 200, a WAV that is never cached, sniffed or able to run anything.
func checkAudio(t *testing.T, h harness, src string) []byte {
	t.Helper()
	rec, res := fetchAudio(h, src, strongMeta)
	hd := rec.Header()
	if !res.Page || rec.Code != http.StatusOK || hd.Get("Content-Type") != "audio/wav" || !strings.Contains(hd.Get("Cache-Control"), "no-store") ||
		hd.Get("X-Content-Type-Options") != "nosniff" || hd.Get("Content-Security-Policy") != "default-src 'none'" {
		t.Fatalf("audio = %d %+v, headers %v", rec.Code, res, hd)
	}
	return rec.Body.Bytes()
}

// A seeded step's page links its recording instead of carrying it; the recording is made again from
// the page's seed, only for this client, in ranges if asked, and never once the code is answered.
func TestSeededStepAudioOnRequest(t *testing.T) {
	h := codeHarness(t, "seeded-test")
	form, src := seededPage(t, h, failHold(t, h))
	if !strings.HasPrefix(src, "/.well-known/aegis/verify?audio=") || seeded.audios.Load() != 0 {
		t.Fatalf("audio src %q, recordings made %d; want a link and none made yet", src, seeded.audios.Load())
	}
	wav := checkAudio(t, h, src)
	code := string(wav[44:])
	if rec, _ := fetchAudio(h, src, strongMeta, "Range", "bytes=0-3"); rec.Code != http.StatusPartialContent || rec.Body.String() != "RIFF" {
		t.Fatalf("range = %d %q, want 206 RIFF", rec.Code, rec.Body.String())
	}
	other := strongMeta
	other.ASN = 64501
	if _, res := fetchAudio(h, src, other); res.Status != http.StatusForbidden || res.Reason != string(engine.TokenBindingMismatch) {
		t.Fatalf("another client's fetch = %+v, want 403 binding mismatch", res)
	}
	if _, res := answerCode(h, form, code); !res.Solved {
		t.Fatalf("the code from the recording = %+v, want solved", res)
	}
	if _, res := fetchAudio(h, src, strongMeta); res.Status != http.StatusForbidden || res.Reason != "code-used" {
		t.Fatalf("audio after the answer = %+v, want 403 code-used", res)
	}
}

// Only a seeded code page's token gets a recording.
func TestAudioNeedsASeededCodePage(t *testing.T) {
	h := codeHarness(t, "fixed-test")
	next := failHold(t, h)
	_, plain := codePage(t, h, next)
	hold, _ := url.Parse(stepUp(t, h))
	for name, tok := range map[string]string{
		"unseeded step's page": plain.Get("token"), "hold page": hold.Query().Get("step"), "ticket": mustQuery(t, next, "step"),
	} {
		if _, res := fetchAudio(h, "/.well-known/aegis/verify?audio="+url.QueryEscape(tok), strongMeta); res.Status != http.StatusForbidden || res.Reason != "audio" {
			t.Errorf("%s: %+v, want 403 audio", name, res)
		}
	}
	if _, res := fetchAudio(h, "/.well-known/aegis/verify?audio=junk", strongMeta); res.Status != http.StatusForbidden || res.Page {
		t.Errorf("junk token: %+v, want 403", res)
	}
}

func mustQuery(t *testing.T, raw, key string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u.Query().Get(key)
}

// A recording that does not belong to the page's answer is never served.
func TestAudioMustMatchTheAnswer(t *testing.T) {
	h := codeHarness(t, "seeded-test")
	_, src := seededPage(t, h, failHold(t, h))
	seeded.drift.Store(true)
	defer seeded.drift.Store(false)
	if rec, res := fetchAudio(h, src, strongMeta); res.Status != http.StatusServiceUnavailable || res.Reason != "code-step-error" || rec.Body.Len() > 64 {
		t.Fatalf("drifting recording = %d %+v", rec.Code, res)
	}
}

// Recordings count against challenge.pow.verify_rate_limit and are made in the heavy slots.
func TestAudioIsLimited(t *testing.T) {
	h := newHarness(t, 0, func(c *config.ChallengeConfig) {
		c.Automation.Mode, c.StepUp.Code, c.PoW.VerifyRateLimit, c.PoW.Argon2MaxConcurrent = "step_up", "seeded-test", 8, 1
	})
	_, src := seededPage(t, h, failHold(t, h))
	seeded.entered, seeded.gate = make(chan struct{}), make(chan struct{})
	done := make(chan engine.VerifyResult)
	go func() { _, res := fetchAudio(h, src, strongMeta); done <- res }()
	<-seeded.entered // the only slot is taken
	if _, res := fetchAudio(h, src, strongMeta); res.Status != http.StatusServiceUnavailable || res.Reason != "verify-busy" {
		t.Errorf("second fetch while busy = %+v, want 503 verify-busy", res)
	}
	close(seeded.gate)
	res := <-done
	seeded.entered, seeded.gate = nil, nil
	if !res.Page {
		t.Fatalf("first fetch = %+v", res)
	}
	for range 10 {
		before := seeded.audios.Load()
		if _, res := fetchAudio(h, src, strongMeta); res.Status == http.StatusTooManyRequests {
			if res.Reason != "verify-rate-limit" || seeded.audios.Load() != before {
				t.Fatalf("over the limit = %+v, recordings %d -> %d", res, before, seeded.audios.Load())
			}
			return
		}
	}
	t.Fatal("no 429 past verify_rate_limit 8")
}
