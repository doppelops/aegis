package codestep_test

import (
	"bytes"
	"encoding/binary"
	"image/color"
	"image/png"
	"slices"
	"testing"

	"github.com/doppelops/aegis/pkg/codestep"
	"github.com/doppelops/aegis/pkg/engine"
)

func TestDigits(t *testing.T) {
	s := codestep.Digits{}
	a, err := s.New(engine.RequestMeta{})
	b, _ := s.New(engine.RequestMeta{})
	if err != nil || len(a.Answer) != 6 || s.Normalize(a.Answer) != a.Answer || bytes.Equal(a.Page.Audio, b.Page.Audio) {
		t.Fatalf("New = %q, %v; two recordings equal: %v", a.Answer, err, bytes.Equal(a.Page.Audio, b.Page.Audio))
	}
	if s.Normalize("12 34-5a6") != "123456" {
		t.Error("Normalize does not keep digits only")
	}
	img, err := png.Decode(bytes.NewReader(a.Page.Image))
	if err != nil || img.Bounds().Dx() != codestep.Width || img.Bounds().Dy() != codestep.Height {
		t.Errorf("picture: %v %v", err, img.Bounds())
	}
	if string(a.Page.Audio[:4]) != "RIFF" || string(a.Page.Audio[8:12]) != "WAVE" || len(a.Page.Audio) < 8000*3 {
		t.Errorf("recording is not a WAV of a few seconds (%d bytes)", len(a.Page.Audio))
	}
}

// DrawLayer paints an additional layer of digits onto a picture.
func TestDrawLayer(t *testing.T) {
	rng := codestep.NewRand()
	img := codestep.Draw("123456", rng)
	before := bytes.Clone(img.Pix)
	ink := color.RGBA{1, 2, 3, 255}
	codestep.DrawLayer(img, "987654", rng, ink, 1.5)
	changed := 0
	for i := 0; i < len(img.Pix); i += 4 {
		if !bytes.Equal(img.Pix[i:i+4], before[i:i+4]) {
			changed++
		}
	}
	if changed < 200 {
		t.Fatalf("DrawLayer changed %d pixels, want a visible layer", changed)
	}
	if code, err := codestep.NewCode(8); err != nil || len(code) != 8 || codestep.Normalize(code) != code {
		t.Fatalf("NewCode = %q, %v", code, err)
	}
}

func TestSpeakRefusesNonDigits(t *testing.T) {
	if _, err := codestep.Speak("12a", codestep.NewRand()); err == nil {
		t.Fatal("Speak accepted a letter")
	}
}

// DigitClips gives every digit's samples as copies, so a step changing them cannot change the
// built-in recordings; EncodeWAV makes the file Speak makes.
func TestDigitClipsAndEncodeWAV(t *testing.T) {
	clips, err := codestep.DigitClips()
	if err != nil {
		t.Fatal(err)
	}
	for d, c := range clips {
		if len(c) < codestep.SampleRate/10 {
			t.Fatalf("digit %d: %d samples, want a spoken clip", d, len(c))
		}
	}
	saved := slices.Clone(clips[7])
	clear(clips[7])
	if again, _ := codestep.DigitClips(); !bytes.Equal(again[7], saved) {
		t.Fatal("changing a returned clip changed the clips")
	}
	wav := codestep.EncodeWAV([]byte{128, 129, 130})
	if len(wav) != 47 || string(wav[:4]) != "RIFF" || string(wav[8:16]) != "WAVEfmt " || binary.LittleEndian.Uint32(wav[24:]) != codestep.SampleRate ||
		string(wav[36:40]) != "data" || binary.LittleEndian.Uint32(wav[40:]) != 3 || !bytes.Equal(wav[44:], []byte{128, 129, 130}) {
		t.Fatalf("EncodeWAV = % x", wav)
	}
}
