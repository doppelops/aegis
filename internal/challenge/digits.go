package challenge

import (
	"github.com/doppelops/aegis/pkg/codestep"
	"github.com/doppelops/aegis/pkg/engine"
)

// The built-in code step, "digits" (pkg/codestep).
func init() { engine.RegisterChallengeStep(codestep.Digits{}) }
