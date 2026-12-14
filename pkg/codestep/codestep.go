// Package codestep holds the building blocks of a code step of the challenge ladder
// (engine.ChallengeStep) and the built-in "digits" step made from them: random codes, a distorted
// picture, a spoken recording. A program built on Aegis can use the blocks for a step of its own. It
// imports the standard library and pkg/engine only.
package codestep

import (
	"bytes"
	"crypto/rand"
	"embed"
	"encoding/binary"
	"errors"
	"image"
	"image/color"
	"image/png"
	"math"
	"math/big"
	mrand "math/rand/v2"
	"slices"
	"strings"
	"sync"

	"github.com/doppelops/aegis/pkg/engine"
)

// Digits is the built-in code step: six random digits, drawn as a distorted picture and spoken as a
// recording made fresh for each code from the clips in digits/ (see its README). Aegis registers it
// as "digits".
type Digits struct{}

const codeDigits = 6

//go:embed digits/*.wav
var digitClips embed.FS

// Name is the step's name in challenge.step_up.code.
func (Digits) Name() string { return "digits" }

// Label and Summary describe the step in the Console's code step picker (engine.DescribedStep).
func (Digits) Label() string { return "Six-digit picture" }

// Summary says what the visitor does.
func (Digits) Summary() string {
	return "Distorted six-digit image with spoken audio fallback."
}

// Normalize keeps the digits only.
func (Digits) Normalize(s string) string { return Normalize(s) }

// Normalize keeps the digits only, so "123 456" and "123-456" count.
func Normalize(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, s)
}

// New makes a six-digit code with its picture and recording.
func (Digits) New(engine.RequestMeta) (engine.StepInstance, error) {
	code, err := NewCode(codeDigits)
	if err != nil {
		return engine.StepInstance{}, err
	}
	rng := NewRand()
	img, err := EncodePNG(Draw(code, rng))
	if err != nil {
		return engine.StepInstance{}, err
	}
	audio, err := Speak(code, rng)
	if err != nil {
		return engine.StepInstance{}, err
	}
	return engine.StepInstance{Answer: code, Page: engine.StepPage{
		Prompt:   "Type the six digits you see in the picture, or press play to hear them.",
		Image:    img,
		ImageAlt: "A picture of a six-digit code. Press play below to hear the digits instead.",
		Audio:    audio, Numeric: true, MaxLen: 12,
	}}, nil
}

// NewCode returns n random digits from crypto/rand.
func NewCode(n int) (string, error) {
	code := make([]byte, n)
	for i := range code {
		d, err := rand.Int(rand.Reader, big.NewInt(10))
		if err != nil {
			return "", err
		}
		code[i] = "0123456789"[d.Int64()]
	}
	return string(code), nil
}

// NewRand returns a fast random source seeded from crypto/rand, for distortion only (never for the
// code itself).
func NewRand() *mrand.Rand {
	var seed [32]byte
	_, _ = rand.Read(seed[:])
	return mrand.New(mrand.NewChaCha8(seed)) //nolint:gosec // G404: seeded from crypto/rand; distortion only
}

// EncodePNG encodes a picture for engine.StepPage.Image.
func EncodePNG(img image.Image) ([]byte, error) {
	var buf bytes.Buffer
	err := png.Encode(&buf, img)
	return buf.Bytes(), err
}

// glyphs are the digits as strokes in a unit box (x right, y down); arcs are expanded by stroke.
// Each digit is a list of strokes, each stroke a list of points.
var glyphs = [10][][]pt{
	{arc(.5, .32, .45, 0, 360)},
	{{{.32, .25}, {.55, .05}, {.55, .95}}, {{.32, .95}, {.78, .95}}},
	{append(arc(.3, .3, .25, 180, 400), pt{.2, .95}, pt{.82, .95})},
	{arc(.28, .28, .23, 200, 450), arc(.72, .3, .23, 270, 520)},
	{{{.65, .95}, {.65, .05}, {.15, .65}, {.85, .65}}},
	{append([]pt{{.78, .05}, {.3, .05}}, arc(.65, .3, .3, 220, 500)...)},
	{arc(.68, .3, .27, 0, 360), {{.72, .06}, {.45, .2}, {.25, .45}, {.2, .68}}},
	{{{.18, .05}, {.82, .05}, {.4, .95}}},
	{arc(.27, .25, .22, 0, 360), arc(.72, .3, .25, 0, 360)},
	{arc(.32, .3, .27, 0, 360), {{.8, .32}, {.75, .6}, {.55, .85}, {.3, .95}}},
}

type pt struct{ x, y float64 }

// shade is a random colour channel in [base, base+spread), with base+spread at most 256.
func shade(rng *mrand.Rand, base, spread int) uint8 {
	return uint8(min(255, base+rng.IntN(spread))) //nolint:gosec // G115: bounded to 0..255 above
}

// arc returns points on an ellipse centred at x 0.5, from angle a0 to a1 (degrees; 0 is right, 90 is
// down).
func arc(cy, rx, ry, a0, a1 float64) []pt {
	const cx = 0.5
	var out []pt
	for a := a0; a <= a1+0.1; a += 15 {
		r := a * math.Pi / 180
		out = append(out, pt{cx + rx*math.Cos(r), cy + ry*math.Sin(r)})
	}
	return out
}

// Picture size: Draw's pictures are Width x Height pixels.
const (
	Width  = 240
	Height = 84
)

// Draw draws digits so that people can read them but text-reading software has a hard time: digits
// crowded until they touch (hard to split apart), the whole picture bent by waves, lines as thick and
// dark as the digits crossing them, and digit-like fragments behind. Every picture differs.
func Draw(code string, rng *mrand.Rand) *image.RGBA {
	const w, h = Width, Height
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	bg := color.RGBA{shade(rng, 228, 24), shade(rng, 228, 24), shade(rng, 222, 24), 255}
	for i := range img.Pix {
		img.Pix[i] = [4]uint8{bg.R, bg.G, bg.B, 255}[i%4]
	}
	bend := newWarp(rng)
	ink := func(base int) color.RGBA {
		return color.RGBA{shade(rng, base, 60), shade(rng, base, 60), shade(rng, base+20, 70), 255}
	}
	slots := layout(code, rng)
	if len(slots) == 0 {
		return img
	}
	last := slots[len(slots)-1]
	left, right := slots[0].x, last.x+last.size*0.62
	for range 16 { // curved digit fragments behind, lighter and thinner, only where the code is, so none reads as an extra digit
		d := glyphs[rng.IntN(10)]
		stroke := d[rng.IntN(len(d))]
		if len(stroke) < 4 {
			continue // a short straight piece looks like a "1"
		}
		from := rng.IntN(len(stroke) - 3)
		size := 22 + rng.Float64()*16
		fx := left + rng.Float64()*max(0, right-left-size*0.62)
		polyline(img, bend.apply(place(stroke[from:from+3+rng.IntN(2)], fx, rng.Float64()*(h-size), size, (rng.Float64()-0.5)*1.2)), 0.9+rng.Float64()*0.6, ink(130))
	}
	drawSlots(img, code, slots, bend, rng, func() (color.RGBA, float64) { return ink(15), 2.4 + rng.Float64()*1.1 })
	for k := range 4 { // crossing lines: two as thick and dark as the digits, two thin
		y0, amp, ph, slope := 12+rng.Float64()*(h-24), 4+rng.Float64()*10, rng.Float64()*6, (rng.Float64()-0.5)*0.3
		var pts []pt
		for px := 0.0; px <= w; px += 4 {
			pts = append(pts, pt{px, y0 + slope*(px-w/2) + amp*math.Sin(px/24+ph)})
		}
		r := map[bool]float64{true: 1.9 + rng.Float64()*0.8, false: 1 + rng.Float64()*0.6}[k < 2]
		polyline(img, bend.apply(pts), r, ink(map[bool]int{true: 15, false: 70}[k < 2]))
	}
	return img
}

// DrawLayer paints an additional layer of digits onto img in the given ink and stroke width, laid
// out and bent like Draw's digits but with its own random placement.
func DrawLayer(img *image.RGBA, code string, rng *mrand.Rand, ink color.RGBA, width float64) {
	drawSlots(img, code, layout(code, rng), newWarp(rng), rng, func() (color.RGBA, float64) { return ink, width })
}

type slot struct{ x, y, size float64 }

// layout places the digits of code: crowded so that neighbours touch, inside the frame after the bend.
func layout(code string, rng *mrand.Rand) []slot {
	slots, x := make([]slot, 0, len(code)), 10+rng.Float64()*8
	for _, d := range code {
		if d < '0' || d > '9' {
			continue
		}
		s := slot{x, 0, 50 + rng.Float64()*10}
		s.y = 10 + rng.Float64()*(Height-s.size-20)
		slots = append(slots, s)
		x += s.size*0.5 + rng.Float64()*3 // narrower than a digit: neighbours touch
	}
	return slots
}

// drawSlots draws the digits of code at slots; style gives each digit its ink and stroke width.
func drawSlots(img *image.RGBA, code string, slots []slot, bend warp, rng *mrand.Rand, style func() (color.RGBA, float64)) {
	i := 0
	for _, d := range code {
		if d < '0' || d > '9' || i >= len(slots) {
			continue
		}
		c, r := style()
		for _, stroke := range glyphs[d-'0'] {
			polyline(img, bend.apply(place(stroke, slots[i].x, slots[i].y, slots[i].size, (rng.Float64()-0.5)*0.9)), r, c)
		}
		i++
	}
}

// place scales, tilts and moves a unit-box stroke so its box starts at (x, y) and is size tall.
func place(stroke []pt, x, y, size, tilt float64) []pt {
	out := make([]pt, len(stroke))
	for j, p := range stroke {
		dx, dy := (p.x-0.5)*size*0.62, (p.y-0.5)*size
		out[j] = pt{x + size*0.31 + dx*math.Cos(tilt) - dy*math.Sin(tilt), y + size*0.5 + dx*math.Sin(tilt) + dy*math.Cos(tilt)}
	}
	return out
}

// warp bends the whole picture with two crossing waves.
type warp struct{ ax, ay, lx, ly, px, py float64 }

func newWarp(rng *mrand.Rand) warp {
	return warp{2.5 + rng.Float64()*2.5, 3 + rng.Float64()*3, 13 + rng.Float64()*9, 16 + rng.Float64()*10, rng.Float64() * 6, rng.Float64() * 6}
}

// apply bends a polyline, first adding points every 3 px so straight strokes bend too.
func (wv warp) apply(pts []pt) []pt {
	var out []pt
	for i, p := range pts {
		if i > 0 {
			a := pts[i-1]
			n := int(math.Hypot(p.x-a.x, p.y-a.y) / 3)
			for s := 1; s < n; s++ {
				t := float64(s) / float64(n)
				out = append(out, wv.at(pt{a.x + (p.x-a.x)*t, a.y + (p.y-a.y)*t}))
			}
		}
		out = append(out, wv.at(p))
	}
	return out
}

func (wv warp) at(p pt) pt {
	return pt{p.x + wv.ax*math.Sin(p.y/wv.ly+wv.px), p.y + wv.ay*math.Sin(p.x/wv.lx+wv.py)}
}

// polyline draws a thick, softly edged line through pts by stamping discs along it.
func polyline(img *image.RGBA, pts []pt, r float64, c color.RGBA) {
	for i := 1; i < len(pts); i++ {
		a, b := pts[i-1], pts[i]
		n := int(math.Hypot(b.x-a.x, b.y-a.y)) + 1
		for s := 0; s <= n; s++ {
			t := float64(s) / float64(n)
			disc(img, a.x+(b.x-a.x)*t, a.y+(b.y-a.y)*t, r, c)
		}
	}
}

func disc(img *image.RGBA, cx, cy, r float64, c color.RGBA) {
	for y := int(cy - r - 1); y <= int(cy+r+1); y++ {
		for x := int(cx - r - 1); x <= int(cx+r+1); x++ {
			cover := min(1, r+0.5-math.Hypot(float64(x)-cx, float64(y)-cy))
			if cover <= 0 || !(image.Point{x, y}.In(img.Rect)) {
				continue
			}
			o := img.PixOffset(x, y)
			for k, v := range [3]uint8{c.R, c.G, c.B} {
				img.Pix[o+k] = uint8(math.Min(float64(img.Pix[o+k]), float64(img.Pix[o+k])*(1-cover)+float64(v)*cover))
			}
		}
	}
}

// Speak joins the digit clips into one 8 kHz 8-bit WAV with random gaps, loudness and a little noise,
// so no two recordings of a code are the same bytes. code must be digits only.
func Speak(code string, rng *mrand.Rand) ([]byte, error) {
	const rate = SampleRate
	pcm := make([]byte, 0, rate*6)
	silence := func(sec float64) {
		for range int(sec * rate) {
			pcm = append(pcm, shade(rng, 126, 5)) // near-silence with a little noise
		}
	}
	clips, err := digitPCM()
	if err != nil {
		return nil, err
	}
	silence(0.4)
	for _, d := range code {
		if d < '0' || d > '9' {
			return nil, errors.New("codestep: Speak takes digits only")
		}
		clip := clips[d-'0']
		gain := 0.75 + rng.Float64()*0.25
		for _, s := range clip {
			v := 128 + (float64(s)-128)*gain + float64(rng.IntN(5)-2)
			pcm = append(pcm, uint8(math.Max(0, math.Min(255, v))))
		}
		silence(0.35 + rng.Float64()*0.35)
	}
	return EncodeWAV(pcm), nil
}

// SampleRate is the rate of DigitClips' samples and of EncodeWAV's files: 8 kHz, 8-bit unsigned, mono.
const SampleRate = 8000

// DigitClips returns the spoken digits 0 to 9 as SampleRate samples (128 is silence), for a step that
// makes its own recording. Each call returns fresh copies.
func DigitClips() ([10][]byte, error) {
	clips, err := digitPCM()
	if err != nil {
		return clips, err
	}
	for i := range clips {
		clips[i] = slices.Clone(clips[i])
	}
	return clips, nil
}

// EncodeWAV wraps SampleRate samples (8-bit unsigned, mono) in a WAV file, as engine.StepPage.Audio
// takes it.
func EncodeWAV(pcm []byte) []byte {
	var buf bytes.Buffer
	n := uint32(len(pcm)) //nolint:gosec // G115: a few seconds of 8 kHz audio, far below 4 GiB
	hdr := []any{[4]byte{'R', 'I', 'F', 'F'}, 36 + n, [4]byte{'W', 'A', 'V', 'E'},
		[4]byte{'f', 'm', 't', ' '}, uint32(16), uint16(1), uint16(1), uint32(SampleRate), uint32(SampleRate), uint16(1), uint16(8),
		[4]byte{'d', 'a', 't', 'a'}, n}
	for _, v := range hdr {
		_ = binary.Write(&buf, binary.LittleEndian, v)
	}
	buf.Write(pcm)
	return buf.Bytes()
}

// digitPCM is the 8-bit samples of each digit's clip, read from the embedded files once.
var digitPCM = sync.OnceValues(func() ([10][]byte, error) {
	var out [10][]byte
	for d := range out {
		pcm, err := clipPCM(rune('0' + d))
		if err != nil {
			return out, err
		}
		out[d] = pcm
	}
	return out, nil
})

// clipPCM returns the 8-bit samples of one digit's clip (its WAV "data" chunk).
func clipPCM(d rune) ([]byte, error) {
	raw, err := digitClips.ReadFile("digits/" + string(d) + ".wav")
	if err != nil {
		return nil, err
	}
	for i := 12; i+8 <= len(raw); {
		size := int(binary.LittleEndian.Uint32(raw[i+4:]))
		if string(raw[i:i+4]) == "data" && i+8+size <= len(raw) {
			return raw[i+8 : i+8+size], nil
		}
		i += 8 + size + size%2
	}
	return nil, errors.New("codestep: digit clip has no data chunk")
}
