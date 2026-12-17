package admin

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/doppelops/aegis/pkg/engine"
)

// The generated reference must offer every decision scope the store accepts (openapi_gen.go keeps its
// own copy of the list).
func TestOpenAPIDecisionScopesMatchEngine(t *testing.T) {
	raw, err := os.ReadFile("../../../docs/reference/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, s := range engine.Scopes() {
		want = append(want, string(s))
	}
	if got := putDecisionScopes(string(raw)); !slices.Equal(got, want) {
		t.Fatalf("openapi PutDecisionRequest scopes = %v, engine.Scopes() = %v: update decisionScopes in openapi_gen.go and go generate", got, want)
	}
}

// putDecisionScopes reads the enum under PutDecisionRequest.properties.scope from the generated YAML
// (yaml.v3 is not allowed in this package; the generator's layout is fixed).
func putDecisionScopes(doc string) []string {
	_, rest, ok := strings.Cut(doc, "\n    PutDecisionRequest:\n")
	if !ok {
		return nil
	}
	_, rest, ok = strings.Cut(rest, "\n        scope:\n          enum:\n")
	if !ok {
		return nil
	}
	var out []string
	for line := range strings.Lines(rest) {
		v, ok := strings.CutPrefix(line, "            - ")
		if !ok {
			break
		}
		out = append(out, strings.TrimSpace(v))
	}
	return out
}
