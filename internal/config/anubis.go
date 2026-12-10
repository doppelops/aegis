package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/textproto"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/doppelops/aegis/pkg/engine"
)

const (
	maxAnubisFileBytes, maxAnubisRules, maxAnubisCIDRs                    = 1 << 20, 1000, 10_000
	maxAnubisHeaderRegexes, maxAnubisHexDifficulty, maxAnubisWeightAdjust = 10_000, 8, 1000
)

// HeaderRegex matches a canonicalized HTTP request header (any value, or Host via RequestMeta.Host) against a compiled RE2 regex.
type HeaderRegex struct {
	Key string
	Re  *regexp.Regexp
}

// AnubisRule is a validated bot policy rule translated from an Anubis botPolicies.yaml file.
type AnubisRule struct {
	ID, Expression     string
	PathRe, UARe       *regexp.Regexp
	HeaderRes          []HeaderRegex
	RemoteAddresses    []netip.Prefix
	Action             engine.Action // "", allow, deny, metarefresh, or pow
	Difficulty, Weight int           // Difficulty is PoW leading-zero bits (Anubis hex * 4)
}

type anubisFile struct {
	Bots        []anubisBot `yaml:"bots"`
	DNSBL       bool        `yaml:"dnsbl"`
	StatusCodes any         `yaml:"status_codes"`
	Store       any         `yaml:"store"`
	OpenGraph   any         `yaml:"openGraph"`
	Impressum   any         `yaml:"impressum"`
	Logging     any         `yaml:"logging"`
	Thresholds  []any       `yaml:"thresholds"`
}

type anubisBot struct {
	Import          string           `yaml:"import"`
	Name            string           `yaml:"name"`
	UserAgentRegex  string           `yaml:"user_agent_regex"`
	PathRegex       string           `yaml:"path_regex"`
	HeadersRegex    anubisHeaderMap  `yaml:"headers_regex"`
	RemoteAddresses StringList       `yaml:"remote_addresses"`
	Expression      anubisExpression `yaml:"expression"`
	Action          string           `yaml:"action"`
	Challenge       *struct {
		Difficulty int    `yaml:"difficulty"`
		Algorithm  string `yaml:"algorithm"`
		ReportAs   int    `yaml:"report_as"`
	} `yaml:"challenge"`
	Weight *struct {
		Adjust int `yaml:"adjust"`
	} `yaml:"weight"`
}

func isYAMLStr(n *yaml.Node) bool { return n.Kind == yaml.ScalarNode && n.Tag == "!!str" }

type (
	rawHeaderRegex   struct{ key, pat string }
	anubisHeaderMap  []rawHeaderRegex
	anubisExpression string
)

func (r *anubisHeaderMap) UnmarshalYAML(v *yaml.Node) error {
	if v.Kind != yaml.MappingNode {
		return fmt.Errorf("headers_regex must be a string map, got %q", v.Value)
	}
	seen, out := make(map[string]struct{}, len(v.Content)/2), make([]rawHeaderRegex, 0, len(v.Content)/2)
	for i := 0; i < len(v.Content); i += 2 {
		kn, vn := v.Content[i], v.Content[i+1]
		key := textproto.CanonicalMIMEHeaderKey(strings.TrimSpace(kn.Value))
		if _, dup := seen[key]; !isYAMLStr(kn) || !isYAMLStr(vn) || key == "" || dup {
			return fmt.Errorf("headers_regex invalid or duplicate entry %q: %q", kn.Value, vn.Value)
		}
		seen[key], out = struct{}{}, append(out, rawHeaderRegex{key: key, pat: vn.Value})
	}
	*r = out
	return nil
}

// UnmarshalYAML decodes either a CEL string or Anubis's {all: [...], any: [...]} block.
func (e *anubisExpression) UnmarshalYAML(v *yaml.Node) error {
	if isYAMLStr(v) {
		*e = anubisExpression(v.Value)
		return nil
	}
	if v.Kind != yaml.MappingNode || len(v.Content) == 0 {
		return fmt.Errorf("expression must be a CEL string or non-empty all/any mapping, got %q", v.Value)
	}
	ops, clauses := map[string]string{"all": " && ", "any": " || "}, make([]string, 0, 2)
	for i := 0; i < len(v.Content); i += 2 {
		kn, vn := v.Content[i], v.Content[i+1]
		op, ok := ops[kn.Value]
		if !isYAMLStr(kn) || !ok {
			return fmt.Errorf("expression: unknown or duplicate key %q (allowed: all, any)", kn.Value)
		}
		delete(ops, kn.Value)
		clause, err := decodeExprGroup(kn.Value, op, vn)
		if err != nil {
			return err
		}
		clauses = append(clauses, clause)
	}
	*e = anubisExpression(strings.Join(clauses, " && "))
	return nil
}

func decodeExprGroup(name, op string, vn *yaml.Node) (string, error) {
	var list StringList
	if err := vn.Decode(&list); err != nil || len(list) == 0 {
		return "", fmt.Errorf("expression.%s must be a non-empty string list", name)
	}
	for i, s := range list {
		if strings.TrimSpace(s) == "" {
			return "", fmt.Errorf("expression.%s must not contain empty items", name)
		}
		list[i] = "(" + s + ")"
	}
	return "(" + strings.Join(list, op) + ")", nil
}

type anubisLoader struct {
	seen          map[string]struct{}
	cidrs, hdrRes int
	rules         []AnubisRule
}

// LoadAnubisImports reads and translates all configured Anubis botPolicies.yaml files with FIFO-safe bounded reads.
func LoadAnubisImports(paths []string) ([]AnubisRule, error) {
	l := anubisLoader{seen: make(map[string]struct{})}
	for _, p := range paths {
		raw, err := ReadBoundedRegularFile(p, maxAnubisFileBytes)
		if err != nil {
			return nil, fmt.Errorf("anubis import %q: %w", p, err)
		}
		if err := l.decode(bytes.NewReader(raw)); err != nil {
			return nil, fmt.Errorf("anubis import %q: %s", p, redactQuoted(err.Error()))
		}
	}
	return l.rules, nil
}

// lineRE finds the line numbers a YAML decode error mentions.
var lineRE = regexp.MustCompile(`line \d+`)

// redactQuoted replaces a decode error with one that keeps only its line numbers, so pointing an
// import at a secret file (a token, a key) never shows any of its content (values or key names) in
// an error message or API response.
func redactQuoted(msg string) string {
	lines := lineRE.FindAllString(msg, 3)
	if len(lines) == 0 {
		return "not a valid Anubis botPolicies.yaml"
	}
	return "not a valid Anubis botPolicies.yaml (" + strings.Join(lines, ", ") + ")"
}

// DecodeAnubisPolicies strictly decodes an Anubis botPolicies.yaml document into validated AnubisRules.
func DecodeAnubisPolicies(r io.Reader) ([]AnubisRule, error) {
	l := anubisLoader{seen: make(map[string]struct{})}
	return l.rules, l.decode(r)
}

func (l *anubisLoader) decode(r io.Reader) error {
	var f anubisFile
	dec := yaml.NewDecoder(r)
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return err
	}
	if err := ensureSingleYAMLDoc(dec); err != nil {
		return err
	}
	if f.DNSBL || len(f.Thresholds) > 0 {
		return errors.New("dnsbl and thresholds are not supported; configure Aegis feeds and scoring.thresholds instead")
	}
	if len(l.rules)+len(f.Bots) > maxAnubisRules {
		return fmt.Errorf("exceeds rule limit (%d)", maxAnubisRules)
	}
	for _, b := range f.Bots {
		l.cidrs, l.hdrRes = l.cidrs+len(b.RemoteAddresses), l.hdrRes+len(b.HeadersRegex)
		if l.cidrs > maxAnubisCIDRs || l.hdrRes > maxAnubisHeaderRegexes {
			return fmt.Errorf("exceeds remote_addresses (%d) or headers_regex (%d) limit", maxAnubisCIDRs, maxAnubisHeaderRegexes)
		}
		rule, err := translateAnubisBot(b)
		if err != nil {
			return err
		}
		if _, dup := l.seen[rule.ID]; dup {
			return fmt.Errorf("duplicate bot name %q", strings.TrimPrefix(rule.ID, "anubis:"))
		}
		l.seen[rule.ID], l.rules = struct{}{}, append(l.rules, rule)
	}
	return nil
}

func translateAnubisBot(b anubisBot) (AnubisRule, error) {
	name, expr := strings.TrimSpace(b.Name), strings.TrimSpace(string(b.Expression))
	if b.Import != "" || name == "" {
		return AnubisRule{}, fmt.Errorf("bot requires a non-empty name and cannot use nested import %q", b.Import)
	}
	if b.PathRegex == "" && b.UserAgentRegex == "" && len(b.HeadersRegex) == 0 && len(b.RemoteAddresses) == 0 && expr == "" {
		return AnubisRule{}, fmt.Errorf("bot %q must define at least one matcher", name)
	}
	r := AnubisRule{ID: "anubis:" + name, Expression: expr}
	err := compileAnubisMatchers(b, &r)
	if err == nil {
		r.Action, r.Difficulty, r.Weight, err = translateAnubisAction(b)
	}
	if err != nil {
		return AnubisRule{}, fmt.Errorf("bot %q: %w", name, err)
	}
	return r, nil
}

func compileAnubisMatchers(b anubisBot, r *AnubisRule) (err error) {
	if b.PathRegex != "" {
		r.PathRe, err = regexp.Compile(b.PathRegex)
	}
	if err == nil && b.UserAgentRegex != "" {
		r.UARe, err = regexp.Compile(b.UserAgentRegex)
	}
	var re *regexp.Regexp
	var p netip.Prefix
	for i := 0; err == nil && i < len(b.HeadersRegex); i++ {
		re, err = regexp.Compile(b.HeadersRegex[i].pat)
		r.HeaderRes = append(r.HeaderRes, HeaderRegex{Key: b.HeadersRegex[i].key, Re: re})
	}
	for i := 0; err == nil && i < len(b.RemoteAddresses); i++ {
		p, err = parseCIDROrIP(b.RemoteAddresses[i])
		r.RemoteAddresses = append(r.RemoteAddresses, p)
	}
	return err
}

func translateAnubisAction(b anubisBot) (engine.Action, int, int, error) {
	switch act := strings.ToUpper(strings.TrimSpace(b.Action)); act {
	case "ALLOW", "DENY":
		if b.Challenge != nil || b.Weight != nil {
			return "", 0, 0, fmt.Errorf("%s cannot set challenge or weight", act)
		}
		return engine.Action(strings.ToLower(act)), 0, 0, nil
	case "CHALLENGE":
		if b.Weight != nil {
			return "", 0, 0, errors.New("CHALLENGE cannot set weight")
		}
		if b.Challenge == nil {
			return engine.ActionPoW, 0, 0, nil
		}
		return translateAnubisChallenge(b.Challenge.Difficulty, b.Challenge.Algorithm)
	case "WEIGH":
		if b.Challenge != nil || b.Weight == nil || b.Weight.Adjust == 0 || b.Weight.Adjust < -maxAnubisWeightAdjust || b.Weight.Adjust > maxAnubisWeightAdjust {
			return "", 0, 0, fmt.Errorf("WEIGH requires non-zero weight.adjust in [-%d,%d] and cannot set challenge", maxAnubisWeightAdjust, maxAnubisWeightAdjust)
		}
		return "", 0, b.Weight.Adjust, nil
	}
	return "", 0, 0, fmt.Errorf("unsupported action %q (allowed: ALLOW, DENY, CHALLENGE, WEIGH)", b.Action)
}

func translateAnubisChallenge(diff int, alg string) (engine.Action, int, int, error) {
	if diff < 0 || diff > maxAnubisHexDifficulty {
		return "", 0, 0, fmt.Errorf("challenge.difficulty %d must be in [0,%d]", diff, maxAnubisHexDifficulty)
	}
	switch strings.ToLower(strings.TrimSpace(alg)) {
	case "", "fast", "slow", "preact":
		return engine.ActionPoW, diff * 4, 0, nil
	case "metarefresh":
		return engine.ActionMetaRefresh, 0, 0, nil
	}
	return "", 0, 0, fmt.Errorf("unsupported challenge.algorithm %q", alg)
}
