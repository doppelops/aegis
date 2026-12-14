package engine

import (
	"slices"
	"sync"
)

// ChallengeStep is a code step of the challenge ladder: what a visitor gets after failing the
// press-and-hold step (challenge.step_up.code names one). Aegis issues, seals, serves and checks it;
// a step only makes instances. The built-in step is "digits" (six digits to read or hear). Add one
// with RegisterChallengeStep from an init function, the way a plugin registers itself.
type ChallengeStep interface {
	Name() string
	// New makes one instance for one visitor. It is called for every page view, so a reload shows a
	// new code.
	New(meta RequestMeta) (StepInstance, error)
	// Normalize turns what the visitor typed into the form Answer and Decoys use (for example,
	// digits only).
	Normalize(answer string) string
}

// StepInstance is one code for one visitor. Aegis keeps only keyed hashes of Answer and Decoys in
// the signed challenge, never the answers themselves.
type StepInstance struct {
	Answer string // the normalized right answer
	// Decoys are optional trap answers: normalized answers a person would not give but an automated
	// solver might. Matching one is proof of automation, reported apart from a plain wrong answer
	// (reason "<step>:proven"), so it is never confused with a typo.
	Decoys []string
	Page   StepPage
}

// StepPage is what the visitor sees. Aegis renders it with its own page, so a step needs no HTML.
type StepPage struct {
	Prompt   string // one plain sentence, e.g. "Type the six digits you see or hear."
	Image    []byte // PNG or GIF, at most 640x320 pixels and 512 KiB; optional
	ImageAlt string
	Audio    []byte // WAV, the spoken alternative to Image; optional
	Numeric  bool   // the answer is digits (phones show a number pad)
	MaxLen   int    // longest answer accepted, at most MaxStepAnswerLen
}

// MaxStepAnswerLen bounds a code step's answer.
const MaxStepAnswerLen = 32

// SeededStep is a ChallengeStep that can make the same instance again from a seed, so Aegis serves
// its recording only when the visitor asks for it, instead of inside every page. Aegis derives the
// seed from its signing key and the page's random nonce; the visitor never sees it. The picture and
// the recording are made apart, so serving one never pays for the other.
type SeededStep interface {
	ChallengeStep
	// NewVisual makes the instance for seed. Its Page.Audio is ignored: the page links the recording
	// instead.
	NewVisual(meta RequestMeta, seed [32]byte) (StepInstance, error)
	// NewAudio makes the recording of the same instance: for one seed it must return the Answer
	// NewVisual gave, and the same WAV bytes every time (a player may fetch it in ranges).
	NewAudio(meta RequestMeta, seed [32]byte) (answer string, wav []byte, err error)
}

// MaxStepAudioBytes bounds a recording a SeededStep returns.
const MaxStepAudioBytes = 1 << 20

var steps = struct {
	sync.RWMutex
	m map[string]ChallengeStep
}{m: map[string]ChallengeStep{}}

// RegisterChallengeStep makes a code step available to challenge.step_up.code. It panics on an
// empty or duplicate name, like the plugin registry.
func RegisterChallengeStep(s ChallengeStep) {
	steps.Lock()
	defer steps.Unlock()
	if s.Name() == "" || steps.m[s.Name()] != nil {
		panic("engine: challenge step name empty or registered twice: " + s.Name())
	}
	steps.m[s.Name()] = s
}

// ChallengeStepByName returns a registered code step.
func ChallengeStepByName(name string) (ChallengeStep, bool) {
	steps.RLock()
	defer steps.RUnlock()
	s, ok := steps.m[name]
	return s, ok
}

// ChallengeSteps lists the registered code steps' names, sorted.
func ChallengeSteps() []string {
	steps.RLock()
	defer steps.RUnlock()
	names := make([]string, 0, len(steps.m))
	for n := range steps.m {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}
