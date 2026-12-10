package admin

import (
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/doppelops/aegis/internal/config"
)

// The only secret files the Control API can write, all inside Aegis's own secrets directory.
// A webhook's file is webhook_<name>.secret.
const (
	secretCloudflareToken = "cloudflare_api_token.secret" //nolint:gosec // file name, not a credential

	maxManagedSecretBytes = 4096
)

// webhookName limits webhook names to what is safe as part of a file name.
var webhookName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// ConfigChange is one connection edit: the next config, the secret files it needs, and the ones it
// stops using.
type ConfigChange struct {
	Next    config.Config
	Secrets map[string]string // file name -> value, written before Next is applied
	Remove  []string          // file names to delete once Next is live
}

// ConfigEdit builds a change from the live config. secretsDir is where Secrets will be written.
type ConfigEdit func(live config.Config, secretsDir string) (ConfigChange, error)

var errNoSuchWebhook = errors.New("no webhook with that name")

type connectionEdit struct {
	dir string
	ConfigChange
}

// store saves value in the managed file and points the env/file setting pair at it.
func (e *connectionEdit) store(file, field, value string, env, path *string) error {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > maxManagedSecretBytes || strings.ContainsFunc(value, unicode.IsControl) {
		return fmt.Errorf("%s must be 1 to %d characters on a single line", field, maxManagedSecretBytes)
	}
	if e.Secrets == nil {
		e.Secrets = map[string]string{}
	}
	e.Secrets[file] = value
	*env, *path = "", filepath.Join(e.dir, file)
	return nil
}

// forget unsets the setting pair and drops the managed file. Files elsewhere are never touched.
func (e *connectionEdit) forget(file string, env, path *string) {
	*env, *path = "", ""
	e.Remove = append(e.Remove, file)
}

// update applies a request's secret fields: clear, replace, or (both empty) keep.
func (e *connectionEdit) update(file, field, value string, clearIt bool, env, path *string) error {
	switch {
	case clearIt:
		e.forget(file, env, path)
	case value != "":
		return e.store(file, field, value, env, path)
	}
	return nil
}

type cloudflareConnectionReq struct {
	Enabled       bool   `json:"enabled"`
	APIToken      string `json:"api_token"`
	ClearAPIToken bool   `json:"clear_api_token"`
	AccountID     string `json:"account_id"`
}

// edit never touches api_base_url or allow_insecure_http, so the token only goes where the server
// config already sends it.
func (req cloudflareConnectionReq) edit(live config.Config, dir string) (ConfigChange, error) {
	e := &connectionEdit{dir: dir, ConfigChange: ConfigChange{Next: live}}
	cf := &e.Next.Cloudflare
	cf.Enabled, cf.AccountID = req.Enabled, strings.TrimSpace(req.AccountID)
	err := e.update(secretCloudflareToken, "api_token", req.APIToken, req.ClearAPIToken, &cf.APITokenEnv, &cf.APITokenFile)
	return e.ConfigChange, err
}

type webhookConnectionReq struct {
	Name              string   `json:"name"`
	URL               string   `json:"url"`
	Format            string   `json:"format"`
	Triggers          []string `json:"triggers"`
	Threshold         int      `json:"threshold"`
	Window            string   `json:"window"`
	Cooldown          string   `json:"cooldown"`
	AllowInsecureHTTP bool     `json:"allow_insecure_http"`
}

// edit adds or updates one webhook. Its URL usually carries a token, so it is stored as a secret and
// never written to aegis.yaml. Without a new URL the saved destination, including whether it may be
// plaintext, stays as it is.
func (req webhookConnectionReq) edit(live config.Config, dir string) (ConfigChange, error) {
	if !webhookName.MatchString(req.Name) {
		return ConfigChange{}, errors.New("name must be 1 to 64 lowercase letters, digits, '-' or '_', starting with a letter or digit")
	}
	e := &connectionEdit{dir: dir, ConfigChange: ConfigChange{Next: live}}
	hooks := slices.Clone(live.Alerts.Webhooks)
	i := slices.IndexFunc(hooks, func(w config.WebhookAlertConfig) bool { return w.Name == req.Name })
	if i < 0 {
		if req.URL == "" {
			return ConfigChange{}, errors.New("url is required for a new webhook")
		}
		i, hooks = len(hooks), append(hooks, config.WebhookAlertConfig{Name: req.Name})
		e.Next.Alerts.Enabled = true // or the webhook just added would never fire
	}
	w := &hooks[i]
	w.Format, w.Triggers, w.Threshold, w.Window, w.Cooldown = req.Format, req.Triggers, req.Threshold, 0, 0
	if err := errors.Join(setDuration(&w.Window, "window", req.Window), setDuration(&w.Cooldown, "cooldown", req.Cooldown)); err != nil {
		return ConfigChange{}, err
	}
	if req.URL != "" {
		url := strings.TrimSpace(req.URL)
		if err := config.ValidateFeedURL(url, req.AllowInsecureHTTP); err != nil {
			return ConfigChange{}, errors.New("url must be an https:// address (http:// only with allow_insecure_http)")
		}
		w.URL, w.AllowInsecureHTTP = "", req.AllowInsecureHTTP
		if err := e.store(webhookSecret(req.Name), "url", url, &w.URLEnv, &w.URLFile); err != nil {
			return ConfigChange{}, err
		}
	}
	e.Next.Alerts.Webhooks = hooks
	return e.ConfigChange, nil
}

func deleteWebhook(name string) ConfigEdit {
	return func(live config.Config, dir string) (ConfigChange, error) {
		hooks := slices.DeleteFunc(slices.Clone(live.Alerts.Webhooks), func(w config.WebhookAlertConfig) bool { return w.Name == name })
		if len(hooks) == len(live.Alerts.Webhooks) {
			return ConfigChange{}, errNoSuchWebhook
		}
		e := &connectionEdit{dir: dir, ConfigChange: ConfigChange{Next: live}}
		e.Next.Alerts.Webhooks = hooks
		if webhookName.MatchString(name) {
			e.Remove = []string{webhookSecret(name)}
		}
		return e.ConfigChange, nil
	}
}

func webhookSecret(name string) string { return "webhook_" + name + ".secret" }

// setDuration parses raw into dst; empty leaves dst unchanged.
func setDuration(dst *config.Duration, field, raw string) error {
	if raw == "" {
		return nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return fmt.Errorf("%s must be a duration such as 30s or 5m", field)
	}
	*dst = config.Duration(d)
	return nil
}

func (h *Handler) handleCloudflareConnection(w http.ResponseWriter, r *http.Request, _ apiState) {
	var req cloudflareConnectionReq
	h.decodeAndApply(w, r, &req, func(c config.Config, dir string) (ConfigChange, error) { return req.edit(c, dir) })
}

func (h *Handler) handlePutWebhook(w http.ResponseWriter, r *http.Request, _ apiState) {
	var req webhookConnectionReq
	h.decodeAndApply(w, r, &req, func(c config.Config, dir string) (ConfigChange, error) { return req.edit(c, dir) })
}

func (h *Handler) handleDeleteWebhook(w http.ResponseWriter, r *http.Request, _ apiState) {
	h.applyConnection(w, deleteWebhook(r.PathValue("name")))
}

func (h *Handler) decodeAndApply(w http.ResponseWriter, r *http.Request, req any, edit ConfigEdit) {
	if err := decodeJSONBody(w, r, req); err != nil {
		writeJSON(w, http.StatusBadRequest, applyConfigResp{Error: err.Error()})
		return
	}
	h.applyConnection(w, edit)
}

func (h *Handler) applyConnection(w http.ResponseWriter, edit ConfigEdit) {
	if h.manageConfig == nil {
		writeJSON(w, http.StatusForbidden, applyConfigResp{Error: "this Aegis cannot save settings"})
		return
	}
	warnings, err := h.manageConfig(edit)
	if err != nil {
		code := http.StatusBadRequest
		switch {
		case errors.Is(err, errNoSuchWebhook):
			code = http.StatusNotFound
		case errors.Is(err, ErrConfigUnavailable):
			code = http.StatusServiceUnavailable
		}
		writeJSON(w, code, applyConfigResp{Error: err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, applyConfigResp{Applied: true, Warnings: warnings})
}
