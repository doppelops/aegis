package engine

import (
	"slices"
	"testing"
)

type namedStep struct{ name string }

func (s namedStep) Name() string                        { return s.name }
func (namedStep) New(RequestMeta) (StepInstance, error) { return StepInstance{}, nil }
func (namedStep) Normalize(a string) string             { return a }

type describedStep struct{ namedStep }

func (describedStep) Label() string   { return "Pictures" }
func (describedStep) Summary() string { return "Pick the right picture." }

func TestCodeStepsPutDigitsFirstAndDescribeSteps(t *testing.T) {
	steps.Lock()
	saved := steps.m
	steps.m = map[string]ChallengeStep{}
	steps.Unlock()
	t.Cleanup(func() { steps.Lock(); steps.m = saved; steps.Unlock() })

	for _, s := range []ChallengeStep{namedStep{"zebra"}, describedStep{namedStep{"alpha"}}, namedStep{"digits"}} {
		RegisterChallengeStep(s)
	}
	got := CodeSteps()
	want := []CodeStepInfo{{ID: "digits", Label: "digits"}, {ID: "alpha", Label: "Pictures", Summary: "Pick the right picture."}, {ID: "zebra", Label: "zebra"}}
	if !slices.Equal(got, want) {
		t.Fatalf("CodeSteps = %+v, want %+v", got, want)
	}
}
