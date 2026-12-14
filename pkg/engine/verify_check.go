package engine

import (
	"net/http"
	"slices"
	"sync"
)

// VerifyCheck looks at a challenge answer after its proof of work has been accepted, so only a client
// that did the work learns what a check looks for. The built-in check is challenge.automation (stock
// automation tools that say so). A Challenger runs its checks in the order they were added.
type VerifyCheck interface {
	// Name is a short fixed word, such as "automation". It starts the reason event history shows:
	// "<name>:<tags>" when the check refused the answer, "<name>-observed:<tags>" when it only saw something.
	Name() string
	// Check scores one answer. It must not keep r after it returns, and must not write a response.
	Check(r *http.Request, meta RequestMeta, sub VerifySubmission) VerifyCheckResult
}

// VerifyCheckPageData is implemented by a VerifyCheck that sends the challenge page a value and wants it
// back at /verify, for example which probe it asked the page to run. The value is sealed into the signed
// challenge, so the client cannot change it, but it can read it: never put a secret in it.
type VerifyCheckPageData interface {
	// PageData returns the value for one challenge, or "" for none. Values longer than
	// MaxVerifyCheckDataBytes are dropped.
	PageData(meta RequestMeta, dec Decision) string
}

// MaxVerifyCheckDataBytes bounds one check's PageData value, so challenge tokens stay small.
const MaxVerifyCheckDataBytes = 256

// VerifySubmission is what a VerifyCheck learns about the answer it scores.
type VerifySubmission struct {
	Kind     Action // the challenge kind (pow, metarefresh)
	Alg      string // the proof-of-work algorithm, such as "pow-sha256"; "" when Kind is not pow
	Nonce    string // the challenge's single-use nonce, to bind client data to this challenge
	Scripted bool   // the answer was sent by the page's script (fetch), not a plain form post
	Data     string // what this check's PageData sealed into the challenge; "" when none
}

// VerifyCheckResult is one check's verdict. Tags are fixed words chosen by the check, never client text.
type VerifyCheckResult struct {
	Score  int      // how strongly the answer looks automated; 0 when nothing was seen
	Tags   []string // what was seen; empty means the check saw nothing worth reporting
	Reject bool     // refuse the answer (the check's own mode decides this, e.g. enforce)
	// StepUp sends the visitor to the next step of the challenge ladder instead of passing them
	// (the check's own mode decides this, e.g. step_up). Reject wins over StepUp.
	StepUp bool
	// StepTo, with StepUp, names the step to send the visitor to. StepToCode skips the press-and-hold
	// step; "" (or any other value) means the configured next step, as does StepToCode when the code
	// step is off. When several checks step up, StepToCode wins whatever the order.
	StepTo string
}

// StepToCode is the StepTo value for the code step (challenge.step_up.code).
const StepToCode = "code"

// Built-in challenge kinds (challenge.default_kind).
const (
	KindPoWSHA256   = "pow-sha256"
	KindPoWArgon2id = "pow-argon2id"
	KindMetarefresh = "metarefresh"
)

var challengeKinds = struct {
	sync.RWMutex
	names []string
}{names: []string{KindPoWSHA256, KindPoWArgon2id, KindMetarefresh}}

// RegisterChallengeKind adds a name that challenge.default_kind accepts. A program that registers one
// must also supply a Challenger that serves it; the built-in Challenger knows only the built-in kinds.
// Call it from an init function, before the configuration is loaded.
func RegisterChallengeKind(name string) {
	challengeKinds.Lock()
	defer challengeKinds.Unlock()
	if name != "" && !slices.Contains(challengeKinds.names, name) {
		challengeKinds.names = append(challengeKinds.names, name)
	}
}

// ChallengeKinds lists the names challenge.default_kind accepts: the built-in kinds, then registered ones.
func ChallengeKinds() []string {
	challengeKinds.RLock()
	defer challengeKinds.RUnlock()
	return slices.Clone(challengeKinds.names)
}
