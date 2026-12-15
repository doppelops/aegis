// Package policy evaluates route-profile structured YAML matchers and canonical CEL rules.
package policy

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/common/types/ref"
	"github.com/google/cel-go/ext"
	"github.com/google/cel-go/interpreter"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

const (
	providerName   = "policy"
	defaultProfile = "default"
)

var _ engine.PolicyEvaluator = (*Evaluator)(nil)

// builtinDefault applies when no custom "default" profile is configured: ACME HTTP-01 validators
// (often datacenter IPs) always pass, and clean traffic sees zero friction.
var builtinDefault = config.ProfileConfig{Rules: []config.RuleConfig{
	{ID: "builtin-acme-challenge", Paths: config.StringList{"/.well-known/acme-challenge/*"}, Action: "allow"},
}}

type rule struct {
	id, reason         string
	action             engine.Action
	difficulty, weight int
	skip, anubisCEL    bool
	mode               engine.Mode
	paths              []func(string) bool
	methods, tags      []string // tags with leading '!' require absence
	emitTags           []string // optional 1-element static slice for RuleConfig.EmitTag
	asn                []uint32
	cidrs              []netip.Prefix
	pathRe, uaRe       *regexp.Regexp
	headerRes          []config.HeaderRegex
	prg                cel.Program
}

type profile struct {
	mode  engine.Mode
	rules []rule
}

// Evaluator is an atomically reloadable engine.PolicyEvaluator.
type Evaluator struct {
	profiles atomic.Pointer[map[string]profile]
}

// New compiles cfg, failing on any invalid matcher or CEL compile/type error.
func New(cfg config.PoliciesConfig) (*Evaluator, error) { return NewChecked(cfg, nil) }

// NewChecked compiles cfg and validates imported Anubis challenge impact via check (if non-nil) before committing.
func NewChecked(cfg config.PoliciesConfig, check func(anubisWeight int, hasDirectChallenge bool) error) (*Evaluator, error) {
	e := &Evaluator{}
	commit, err := e.PrepareReloadChecked(cfg, check)
	if err == nil {
		commit()
	}
	return e, err
}

// PrepareReload compiles every profile without touching active state and returns an infallible commit.
func (e *Evaluator) PrepareReload(cfg config.PoliciesConfig) (func(), error) {
	return e.PrepareReloadChecked(cfg, nil)
}

// PrepareReloadChecked compiles every profile and Anubis imports without mutating active state.
func (e *Evaluator) PrepareReloadChecked(cfg config.PoliciesConfig, check func(anubisWeight int, hasDirectChallenge bool) error) (func(), error) {
	env, err := newEnv()
	if err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	anubisRules, err := compileAnubisImports(env, cfg.AnubisImports, check)
	if err != nil {
		return nil, err
	}
	src := map[string]config.ProfileConfig{defaultProfile: builtinDefault}
	maps.Copy(src, cfg.Profiles) // a configured "default" replaces the built-in one
	profiles := make(map[string]profile, len(src))
	for name, pc := range src {
		expanded, err := config.ExpandProfileRules(pc)
		if err != nil {
			return nil, fmt.Errorf("policy: profile %q: %w", name, err)
		}
		p := profile{mode: engine.Mode(pc.Enforcement), rules: make([]rule, 0, len(expanded))}
		for _, rc := range expanded {
			r, err := compileRule(env, rc)
			if err != nil {
				return nil, fmt.Errorf("policy: profile %q rule %q: %w", name, rc.ID, err)
			}
			p.rules = append(p.rules, r)
		}
		if name == defaultProfile {
			if err := appendAnubisRules(&p.rules, anubisRules); err != nil {
				return nil, err
			}
		}
		profiles[name] = p
	}
	return func() { e.profiles.Store(&profiles) }, nil
}

func appendAnubisRules(dst *[]rule, extra []rule) error {
	for _, ar := range extra {
		if slices.ContainsFunc(*dst, func(r rule) bool { return r.id == ar.id }) {
			return fmt.Errorf("policy: profile %q duplicate rule id %q", defaultProfile, ar.id)
		}
		*dst = append(*dst, ar)
	}
	return nil
}

func compileAnubisImports(baseEnv *cel.Env, paths []string, check func(int, bool) error) ([]rule, error) {
	imported, err := config.LoadAnubisImports(paths)
	if err != nil || len(imported) == 0 {
		return nil, err
	}
	anubisEnv, err := baseEnv.Extend(
		cel.Variable("path", cel.StringType), cel.Variable("userAgent", cel.StringType),
		cel.Variable("remoteAddress", cel.StringType), cel.Variable("host", cel.StringType), cel.Variable("method", cel.StringType),
	)
	if err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	out, weightSum, hasChal := make([]rule, 0, len(imported)), 0, false
	for _, ar := range imported {
		r := rule{
			id: ar.ID, reason: "policy:" + ar.ID, action: ar.Action, difficulty: ar.Difficulty, weight: ar.Weight,
			cidrs: ar.RemoteAddresses, pathRe: ar.PathRe, uaRe: ar.UARe, headerRes: ar.HeaderRes, anubisCEL: ar.Expression != "",
		}
		if ar.Expression != "" {
			if r.prg, err = compileCEL(anubisEnv, ar.Expression); err != nil {
				return nil, fmt.Errorf("policy: rule %q: %w", ar.ID, err)
			}
		}
		weightSum, hasChal = weightSum+max(ar.Weight, 0), hasChal || ar.Action == engine.ActionPoW || ar.Action == engine.ActionMetaRefresh
		out = append(out, r)
	}
	if check != nil {
		return out, check(weightSum, hasChal)
	}
	return out, nil
}

func compileRule(env *cel.Env, rc config.RuleConfig) (rule, error) {
	r := rule{
		id: rc.ID, reason: "policy:" + rc.ID, weight: rc.Weight, mode: engine.Mode(rc.Mode), skip: rc.Action == "skip_challenge",
		methods: slices.Clone(rc.Methods), tags: slices.Clone(rc.Tags), asn: slices.Clone(rc.ASN),
	}
	if rc.EmitTag != "" {
		r.emitTags = []string{rc.EmitTag}
	}
	if !r.skip {
		r.action = engine.Action(rc.Action) // config validation limits this to "", allow, or deny
	}
	for _, g := range rc.Paths {
		match, err := compileGlob(g)
		if err != nil {
			return rule{}, err
		}
		r.paths = append(r.paths, match)
	}
	if rc.CEL == "" {
		return r, nil
	}
	var err error
	r.prg, err = compileCEL(env, rc.CEL)
	return r, err
}

func compileCEL(env *cel.Env, expr string) (cel.Program, error) {
	ast, iss := env.Compile(expr)
	if iss.Err() != nil {
		return nil, iss.Err()
	}
	if !ast.OutputType().IsExactType(cel.BoolType) {
		return nil, fmt.Errorf("cel expression must return bool, got %s", ast.OutputType())
	}
	return env.Program(ast, precompileLiterals())
}

// Name returns the provider name recorded in decision audit trails.
func (*Evaluator) Name() string { return providerName }

// Evaluate runs the request's profile rules top-to-bottom without mutating snap.
func (e *Evaluator) Evaluate(ctx context.Context, snap *engine.EvalSnapshot) (engine.PolicyOutcome, error) {
	name := cmp.Or(snap.Meta.Profile, defaultProfile)
	prof, ok := (*e.profiles.Load())[name]
	if !ok {
		return engine.PolicyOutcome{}, fmt.Errorf("unknown policy profile %q", name)
	}
	out := engine.PolicyOutcome{Mode: prof.mode, ProfileMode: prof.mode}
	tags := snap.Tags
	var act map[string]any
	for i := range prof.rules {
		r := &prof.rules[i]
		matched, err := r.match(ctx, snap, tags, &act, snap.Score+out.ScoreDelta)
		if err != nil {
			out.Audit = append(out.Audit, engine.AuditEntry{Provider: providerName, RuleID: r.id, Reason: engine.ReasonPolicyError, Err: err.Error()})
			continue
		}
		if !matched {
			continue
		}
		if r.action != "" && r.mode == engine.ModeShadow {
			noteTrial(&out, r)
			continue
		}
		if len(r.emitTags) > 0 {
			emitPolicyTag(&out, &tags, snap.Tags, r.emitTags, act)
		}
		out.ScoreDelta += r.weight
		out.SkipChallenge = out.SkipChallenge || r.skip
		out.Audit = append(out.Audit, engine.AuditEntry{Provider: providerName, RuleID: r.id, Reason: r.reason, Tags: r.emitTags, Delta: r.weight, Action: r.action})
		if r.action != "" { // only terminal rules may override the profile mode (config validation enforces it)
			out.Action, out.Difficulty, out.Reason, out.Mode = r.action, r.difficulty, r.reason, cmp.Or(r.mode, prof.mode)
			out.RuleMode = r.mode != ""
			break
		}
	}
	return out, nil
}

// emitPolicyTag records a matched rule's emit_tag in out.Tags and updates the local tags view
// (never mutating snap.Tags) so downstream rules and CEL expressions in the same profile see it.
func emitPolicyTag(out *engine.PolicyOutcome, tags *[]string, base, emit []string, act map[string]any) {
	tag := emit[0]
	if !slices.Contains(out.Tags, tag) {
		if len(out.Tags) == 0 {
			out.Tags = slices.Clip(emit)
		} else {
			out.Tags = append(out.Tags, tag)
		}
	}
	if !slices.Contains(*tags, tag) {
		if len(*tags) == 0 {
			*tags = slices.Clip(emit)
		} else {
			if len(*tags) == len(base) {
				*tags = slices.Clone(base)
			}
			*tags = append(*tags, tag)
		}
		if act != nil {
			act["tags"] = *tags
		}
	}
}

// noteTrial records what a rule on trial would do; evaluation carries on as if it had not matched.
func noteTrial(out *engine.PolicyOutcome, r *rule) {
	out.Audit = append(out.Audit, engine.AuditEntry{Provider: providerName, RuleID: r.id, Reason: r.reason, Action: r.action})
	if out.Trial == "" {
		out.Trial, out.TrialReason = r.action, r.reason
	}
}

// match checks cheap structured and regex/CIDR matchers before CEL; act is built lazily on the first CEL rule.
func (r *rule) match(ctx context.Context, snap *engine.EvalSnapshot, tags []string, act *map[string]any, score int) (bool, error) {
	m := &snap.Meta
	if (len(r.paths) > 0 && !slices.ContainsFunc(r.paths, func(f func(string) bool) bool { return f(m.Path) })) ||
		(len(r.methods) > 0 && !slices.ContainsFunc(r.methods, func(s string) bool { return strings.EqualFold(s, m.Method) })) ||
		(len(r.asn) > 0 && !slices.Contains(r.asn, m.ASN)) || !r.matchAnubis(m) {
		return false, nil
	}
	for _, t := range r.tags {
		if tag, negated := strings.CutPrefix(t, "!"); slices.Contains(tags, tag) == negated {
			return false, nil
		}
	}
	if r.prg == nil {
		return true, nil
	}
	if *act == nil {
		*act = activation(snap, tags)
	}
	if r.anubisCEL && (*act)["path"] == nil {
		(*act)["path"], (*act)["userAgent"], (*act)["remoteAddress"], (*act)["host"], (*act)["method"] =
			(*act)["req.path"], (*act)["req.ua"], (*act)["req.ip"], (*act)["req.host"], (*act)["req.method"]
	}
	(*act)["score"] = int64(score)
	val, _, err := r.prg.ContextEval(ctx, *act)
	return val == types.True, err // compileCEL type-checks the result as bool
}

func (r *rule) matchAnubis(m *engine.RequestMeta) bool {
	if len(r.cidrs) > 0 && (!m.ClientIP.IsValid() || !slices.ContainsFunc(r.cidrs, func(p netip.Prefix) bool { return p.Contains(m.ClientIP.Unmap()) })) {
		return false
	}
	if (r.pathRe != nil && !r.pathRe.MatchString(m.Path)) || (r.uaRe != nil && !r.uaRe.MatchString(m.UserAgent)) {
		return false
	}
	for _, h := range r.headerRes {
		if (h.Key == "Host" && (m.Host == "" || !h.Re.MatchString(m.Host))) ||
			(h.Key != "Host" && !slices.ContainsFunc(m.Headers[h.Key], h.Re.MatchString)) {
			return false
		}
	}
	return true
}

func activation(snap *engine.EvalSnapshot, tags []string) map[string]any {
	m := &snap.Meta
	// Header maps are bounded by the server's MaxHeaderBytes and discarded after the request.
	headers := make(map[string]string, len(m.Headers))
	for k, v := range m.Headers {
		if len(v) > 0 {
			headers[k] = strings.Join(v, ", ") // the combined form of RFC 9110 section 5.3
		}
	}
	var ip, prefix string
	if m.ClientIP.IsValid() {
		ip = m.ClientIP.Unmap().String()
	}
	if m.Prefix.IsValid() {
		prefix = m.Prefix.String()
	}
	return map[string]any{
		"req.ip": ip, "req.prefix": prefix, "req.asn": uint64(m.ASN), "req.asn_org": m.ASNOrg, "req.country": m.Country,
		"req.ja4": m.JA4, "req.header_fp": m.HeaderFP, "req.host": m.Host, "req.method": m.Method, "req.path": m.Path, "req.ua": m.UserAgent,
		"req.protocol": cmp.Or(m.Protocol, "web"), "req.mcp_method": m.MCPMethod, "req.mcp_tool": m.MCPTool,
		"headers": headers, "tags": tags,
	}
}

// compileGlob uses path.Match syntax per segment; a trailing "/*" on a literal prefix matches the
// whole subtree, consistent with route `paths`.
func compileGlob(glob string) (func(string) bool, error) {
	if prefix, ok := strings.CutSuffix(glob, "/*"); ok && !strings.ContainsAny(prefix, `*?[\`) {
		return func(p string) bool { return p == prefix || strings.HasPrefix(p, prefix+"/") }, nil
	}
	if _, err := path.Match(glob, ""); err != nil {
		return nil, fmt.Errorf("invalid path glob %q: %w", glob, err)
	}
	return func(p string) bool { ok, _ := path.Match(glob, p); return ok }, nil
}

func compileRegex(pattern string) (func(string) bool, error) {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}
	return re.MatchString, nil
}

func compileCIDR(cidr string) (func(string) bool, error) {
	p, err := netip.ParsePrefix(cidr)
	if err == nil && p.Addr().Is4In6() { // addresses are unmapped before matching, so mapped prefixes must be too
		if p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96); !p.IsValid() {
			err = fmt.Errorf("IPv4-mapped prefix %q must be at least /96", cidr)
		}
	}
	if err != nil {
		return nil, err
	}
	return func(ip string) bool {
		a, err := netip.ParseAddr(ip)
		return err == nil && p.Contains(a.Unmap())
	}, nil
}

// helper is a (string, string) -> bool CEL function whose second argument is compiled once.
type helper struct {
	name    string
	compile func(string) (func(string) bool, error)
}

var helpers = [3]helper{{"regex", compileRegex}, {"in_cidr", compileCIDR}, {"path_match", compileGlob}}

func precompileLiterals() cel.ProgramOption {
	opts := make([]*interpreter.RegexOptimization, 0, len(helpers))
	for _, h := range helpers {
		opts = append(opts, h.opt())
	}
	return cel.OptimizeRegex(opts...)
}

// opt precompiles literal second arguments at program creation so malformed literals fail
// startup/reload; non-literal arguments compile per call (never cached, so memory stays bounded).
func (h helper) opt() *interpreter.RegexOptimization {
	return &interpreter.RegexOptimization{Function: h.name, RegexIndex: 1, Factory: func(call interpreter.InterpretableCall, arg string) (interpreter.InterpretableCall, error) {
		match, err := h.compile(arg)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", h.name, err)
		}
		return interpreter.NewCall(call.ID(), call.Function(), call.OverloadID(), call.Args(), func(args ...ref.Val) ref.Val {
			return applyMatch(match, args[0])
		}), nil
	}}
}

func (h helper) decl() cel.EnvOption {
	return cel.Function(h.name, cel.Overload(h.name+"_string_string", []*cel.Type{cel.StringType, cel.StringType}, cel.BoolType,
		cel.BinaryBinding(func(lhs, rhs ref.Val) ref.Val {
			arg, ok := rhs.(types.String)
			if !ok {
				return types.NoSuchOverloadErr()
			}
			match, err := h.compile(string(arg))
			if err != nil {
				return types.WrapErr(err)
			}
			return applyMatch(match, lhs)
		})))
}

func applyMatch(match func(string) bool, v ref.Val) ref.Val {
	if s, ok := v.(types.String); ok {
		return types.Bool(match(string(s)))
	}
	return types.NoSuchOverloadErr()
}

func newEnv() (*cel.Env, error) {
	opts := []cel.EnvOption{
		cel.Variable("req.asn", cel.UintType),
		cel.Variable("req.asn_org", cel.StringType),
		cel.Variable("headers", cel.MapType(cel.StringType, cel.StringType)),
		cel.Variable("tags", cel.ListType(cel.StringType)),
		cel.Variable("score", cel.IntType),
	}
	for _, v := range []string{"ip", "prefix", "country", "ja4", "header_fp", "host", "method", "path", "ua", "protocol", "mcp_method", "mcp_tool"} {
		opts = append(opts, cel.Variable("req."+v, cel.StringType))
	}
	for _, h := range helpers {
		opts = append(opts, h.decl())
	}
	// Standard CEL string helpers (lowerAscii, upperAscii, trim, split, ...) from cel-go itself.
	opts = append(opts, ext.Strings())
	return cel.NewEnv(opts...)
}
