//go:build !aegis_no_waf

// Package waf is the optional web application firewall: Coraza running the OWASP Core Rule Set
// (ADR-0017). Build with -tags aegis_no_waf to leave both out of the binary.
package waf

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"

	"github.com/doppelops/aegis/internal/config"
)

const (
	maxRulesFile = 1 << 20
	maxRuleIDs   = 5
	// statusClientClosedRequest is reported when the client leaves while waiting to be checked.
	statusClientClosedRequest = 499
	// largeBody is where inspection gets expensive (about 3 ms of CPU per KiB).
	largeBody = 4 << 10
)

// baseDirectives are the engine settings from Coraza's recommended configuration that Aegis needs.
// The engine is always on: the caller decides whether a verdict blocks or is only recorded. A body
// cut off at the inspection limit does not parse, so parse errors only count for complete bodies.
// Coraza ignores arguments past SecArgumentsLimit, so a request that reaches it is refused (200007):
// otherwise padding would hide an attack from every rule.
const baseDirectives = `
SecRuleEngine On
SecResponseBodyAccess Off
SecRequestBodyLimitAction ProcessPartial
SecRequestBodyJsonDepthLimit 1024
SecArgumentsLimit 1000
SecRule REQUEST_HEADERS:Content-Type "^(?:application(?:/soap\+|/)|text/)xml" "id:200000,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"
SecRule REQUEST_HEADERS:Content-Type "^application/json" "id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
SecRule REQUEST_HEADERS:Content-Type "^application/[a-z0-9.-]+[+]json" "id:200006,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
SecRule REQBODY_ERROR "!@eq 0" "id:200002,phase:2,t:none,log,deny,status:400,msg:'Failed to parse request body',chain"
  SecRule INBOUND_DATA_ERROR "!@eq 1"
SecRule &ARGS "@ge 1000" "id:200007,phase:2,t:none,log,deny,status:400,msg:'Too many arguments to inspect them all'"
`

// Firewall checks requests against the rules. It is safe for concurrent use.
type Firewall struct {
	waf       coraza.WAF
	bodyLimit int
	// large limits how many large requests (long URL, headers or body) are checked at once to half the
	// CPUs, so a flood of them queues instead of starving every other request.
	large chan struct{}
}

// New compiles the rules, so a mistake in waf.rules_file is reported before any request is served.
func New(cfg config.WAFConfig) (*Firewall, error) {
	var custom []byte
	if cfg.RulesFile != "" {
		var err error
		if custom, err = config.ReadBoundedRegularFile(cfg.RulesFile, maxRulesFile); err != nil {
			return nil, fmt.Errorf("waf: read waf.rules_file: %w", err)
		}
	}
	conf := coraza.NewWAFConfig().WithRootFS(coreruleset.FS).WithDirectives(baseDirectives)
	for _, d := range directives(cfg, string(custom)) {
		conf = conf.WithDirectives(d)
	}
	w, err := coraza.NewWAF(conf)
	if err != nil {
		return nil, fmt.Errorf("waf: load rules (Coraza also needs a writable temporary directory): %w", err)
	}
	return &Firewall{waf: w, bodyLimit: cfg.RequestBodyLimit, large: make(chan struct{}, max(1, runtime.GOMAXPROCS(0)/2))}, nil
}

// directives returns the settings that depend on the configuration, in load order.
func directives(cfg config.WAFConfig, custom string) []string {
	body := "SecRequestBodyAccess Off"
	if cfg.RequestBodyLimit > 0 {
		// The in-memory limit equals the limit, so a body is never spooled to disk.
		body = fmt.Sprintf("SecRequestBodyAccess On\nSecRequestBodyLimit %d\nSecRequestBodyInMemoryLimit %d", cfg.RequestBodyLimit, cfg.RequestBodyLimit)
	}
	out := []string{
		body,
		"Include @crs-setup.conf.example",
		fmt.Sprintf(`SecAction "id:900000,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level=%d"`, cfg.ParanoiaLevel),
	}
	if strings.TrimSpace(custom) != "" {
		out = append(out, custom)
	}
	out = append(out, "Include @owasp_crs/REQUEST-*.conf")
	if len(cfg.ExcludeRules) > 0 {
		ids := make([]string, len(cfg.ExcludeRules))
		for i, id := range cfg.ExcludeRules {
			ids[i] = strconv.Itoa(id)
		}
		out = append(out, "SecRuleRemoveById "+strings.Join(ids, " "))
	}
	return out
}

// Inspect checks one request from client. A status of 0 means the rules let it through; otherwise
// status is what they would answer and rules names the rules that matched. The request body is read
// up to the inspection limit and put back, so the request can still be forwarded whole.
//
// An error with a non-zero status means the client's body could not be read and the request cannot be
// forwarded. An error with status 0 is the firewall's own failure.
func (f *Firewall) Inspect(r *http.Request, client netip.Addr) (status int, rules []int, err error) {
	tx := f.waf.NewTransaction()
	defer func() {
		tx.ProcessLogging()
		if cerr := tx.Close(); cerr != nil && err == nil && status == 0 {
			err = fmt.Errorf("waf: %w", cerr)
		}
	}()
	big := headSize(r) > largeBody
	release, err := f.slot(r, big)
	if err != nil {
		return statusClientClosedRequest, nil, err
	}
	it := processHeaders(tx, r, client)
	release() // not held while the client sends its body
	if it != nil {
		status, rules = verdict(tx, it)
		return status, rules, nil
	}
	return f.inspectBody(tx, r, big)
}

// slot waits for one of the large-request slots when big, and returns the function that frees it.
func (f *Firewall) slot(r *http.Request, big bool) (func(), error) {
	if !big {
		return func() {}, nil
	}
	select {
	case f.large <- struct{}{}:
		return func() { <-f.large }, nil
	case <-r.Context().Done():
		return nil, fmt.Errorf("waf: %w", r.Context().Err())
	}
}

// headSize is roughly how many bytes of URL and headers the rules will read.
func headSize(r *http.Request) int {
	n := len(r.URL.Path) + len(r.URL.RawQuery) + len(r.Host)
	for name, values := range r.Header {
		for _, v := range values {
			n += len(name) + len(v)
		}
	}
	return n
}

// inspectBody reads the body up to the limit and runs the rules that need it. These also read the
// URL's arguments, so a big URL or header set needs a slot here even with no body.
func (f *Firewall) inspectBody(tx types.Transaction, r *http.Request, big bool) (int, []int, error) {
	var head []byte
	access := tx.IsRequestBodyAccessible()
	if access {
		var err error
		if head, err = f.peekBody(r); err != nil {
			return http.StatusBadRequest, nil, fmt.Errorf("waf: read request body: %w", err)
		}
	}
	release, err := f.slot(r, big || len(head) > largeBody)
	if err != nil {
		return statusClientClosedRequest, nil, err
	}
	defer release()
	if access {
		it, _, err := tx.WriteRequestBody(head)
		if err != nil {
			return 0, nil, fmt.Errorf("waf: %w", err)
		}
		if it != nil {
			status, rules := verdict(tx, it)
			return status, rules, nil
		}
	}
	it, err := tx.ProcessRequestBody()
	if err != nil {
		return 0, nil, fmt.Errorf("waf: %w", err)
	}
	// A body that reached the limit was already evaluated inside WriteRequestBody.
	if it == nil {
		it = tx.Interruption()
	}
	if it == nil {
		return 0, nil, nil
	}
	status, rules := verdict(tx, it)
	return status, rules, nil
}

func processHeaders(tx types.Transaction, r *http.Request, client netip.Addr) *types.Interruption {
	addr := ""
	if client.IsValid() {
		addr = client.Unmap().String()
	}
	tx.ProcessConnection(addr, 0, "", 0)
	tx.ProcessURI(r.URL.String(), r.Method, r.Proto)
	for name, values := range r.Header {
		for _, v := range values {
			tx.AddRequestHeader(name, v)
		}
	}
	// net/http moves Host and Transfer-Encoding out of r.Header; the rules need both.
	if r.Host != "" {
		tx.AddRequestHeader("Host", r.Host)
		tx.SetServerName(r.Host)
	}
	for _, te := range r.TransferEncoding {
		tx.AddRequestHeader("Transfer-Encoding", te)
	}
	return tx.ProcessRequestHeaders()
}

type replayBody struct {
	io.Reader
	io.Closer
}

// peekBody reads at most the inspection limit from the body and puts those bytes back in front of
// the rest, so memory use does not grow with the size of an upload.
func (f *Firewall) peekBody(r *http.Request) ([]byte, error) {
	if r.Body == nil || r.Body == http.NoBody {
		return nil, nil
	}
	orig := r.Body
	head, err := io.ReadAll(io.LimitReader(orig, int64(f.bodyLimit)))
	r.Body = replayBody{Reader: io.MultiReader(bytes.NewReader(head), orig), Closer: orig}
	return head, err
}

// verdict turns an interruption into an HTTP status and the IDs of the rules behind it. The Core
// Rule Set blocks from a scoring rule (949xxx), so the rules that added to the score are reported.
func verdict(tx types.Transaction, it *types.Interruption) (int, []int) {
	status := it.Status
	if status < 400 || status > 599 {
		status = http.StatusForbidden
	}
	var ids []int
	for _, m := range tx.MatchedRules() {
		id := m.Rule().ID()
		if m.Message() == "" || bookkeeping(id) || slices.Contains(ids, id) {
			continue
		}
		if ids = append(ids, id); len(ids) == maxRuleIDs {
			break
		}
	}
	if len(ids) == 0 {
		ids = []int{it.RuleID}
	}
	return status, ids
}

// bookkeeping reports Core Rule Set rules that set up or total the score and detect nothing.
func bookkeeping(id int) bool {
	family := id / 1000
	return family == 901 || family == 949 || family == 980
}
