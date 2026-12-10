package admin

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/doppelops/aegis/internal/config"
)

const (
	maxConfigValidateBytes   = 256 << 10        // 256 KiB cap on YAML validation and apply payloads
	maxConcurrentValidations = 4                // cap parallel YAML+CEL dry-run compiles on the admin plane
	configValidateReadLimit  = 10 * time.Second // bound slow-body reads before acquiring a CPU compile slot
)

// ErrConfigUnavailable indicates PUT /api/v1/config cannot persist to disk (no --config, symlink, or read-only filesystem).
var ErrConfigUnavailable = errors.New("config file unavailable or read-only")

type validateConfigResp struct {
	Valid    bool     `json:"valid"`
	Warnings []string `json:"warnings,omitempty"`
	Error    string   `json:"error,omitempty"`
}

type applyConfigResp struct {
	Applied  bool     `json:"applied"`
	Warnings []string `json:"warnings,omitempty"`
	Error    string   `json:"error,omitempty"`
}

func readYAMLBody(w http.ResponseWriter, r *http.Request) ([]byte, int, string) {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || (mt != "application/yaml" && mt != "application/x-yaml") {
		return nil, http.StatusUnsupportedMediaType, "Content-Type must be application/yaml"
	}
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(configValidateReadLimit))
	r.Body = http.MaxBytesReader(w, r.Body, maxConfigValidateBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return nil, http.StatusRequestEntityTooLarge, fmt.Sprintf("config payload exceeds %d KiB limit", maxConfigValidateBytes>>10)
		}
		return nil, http.StatusBadRequest, err.Error()
	}
	return raw, 0, ""
}

// decodeYAMLConfig enforces YAML Content-Type, 10s read deadline, 256 KiB cap, compile concurrency limit,
// strict KnownFields(true) decoding, redacted secret preservation, and boot-baseline reload compatibility.
func (h *Handler) decodeYAMLConfig(w http.ResponseWriter, r *http.Request, marshalRestored bool) ([]byte, config.Config, func(), int, string) {
	raw, errCode, errMsg := readYAMLBody(w, r)
	if errCode != 0 {
		return nil, config.Config{}, nil, errCode, errMsg
	}
	select {
	case h.validateSem <- struct{}{}:
	default:
		return nil, config.Config{}, nil, http.StatusServiceUnavailable, "too many concurrent config operations"
	}
	release := func() { <-h.validateSem }
	cfg, err := config.DecodeRaw(bytes.NewReader(raw))
	if err != nil {
		release()
		return nil, config.Config{}, nil, http.StatusBadRequest, err.Error()
	}
	replaced, err := restoreRedactedSecrets(&cfg, h.state.Load().cfg)
	if err == nil {
		err = cfg.Validate()
	}
	if err != nil {
		release()
		return nil, config.Config{}, nil, http.StatusBadRequest, err.Error()
	}
	if replaced && marshalRestored {
		if raw, errCode, errMsg = marshalBoundedYAML(cfg); errCode != 0 {
			release()
			return nil, config.Config{}, nil, errCode, errMsg
		}
	}
	if h.bootCfg.Version != 0 {
		if err := config.CheckReloadCompatible(h.bootCfg, cfg); err != nil {
			release()
			return nil, config.Config{}, nil, http.StatusBadRequest, err.Error()
		}
	}
	return raw, cfg, release, 0, ""
}

func marshalBoundedYAML(cfg config.Config) ([]byte, int, string) {
	out, err := config.MarshalYAML(cfg)
	if err != nil {
		return nil, http.StatusInternalServerError, err.Error()
	}
	if len(out) > maxConfigValidateBytes {
		return nil, http.StatusRequestEntityTooLarge, fmt.Sprintf("expanded config exceeds %d KiB limit", maxConfigValidateBytes>>10)
	}
	return out, 0, ""
}

// handleValidateConfig dry-runs strict YAML decoding, schema validation, optional CEL/policy & strong-binding
// checks, and boot-baseline reload compatibility without mutating live state or reading external files/secrets.
func (h *Handler) handleValidateConfig(w http.ResponseWriter, r *http.Request, _ apiState) {
	if h.validateConfig == nil {
		writeJSON(w, http.StatusServiceUnavailable, validateConfigResp{Valid: false, Error: "config validator unavailable"})
		return
	}
	_, cfg, release, errCode, errMsg := h.decodeYAMLConfig(w, r, false)
	if errCode != 0 {
		writeJSON(w, errCode, validateConfigResp{Valid: false, Error: errMsg})
		return
	}
	defer release()
	if err := h.validateConfig(cfg); err != nil {
		writeJSON(w, http.StatusBadRequest, validateConfigResp{Valid: false, Error: err.Error()})
		return
	}
	var warnings []string
	if h.bootCfg.Version != 0 {
		warnings = config.DiffRestartRequired(h.bootCfg, cfg)
	}
	warnings = append(warnings, cfg.Lint()...)
	// Dry-run stays valid (it reads nothing), but says what Save would refuse.
	for _, name := range serverOnlyChanges(h.state.Load().cfg, cfg) {
		warnings = append(warnings, name+" can only be changed in aegis.yaml on the server; Save will refuse it")
	}
	writeJSON(w, http.StatusOK, validateConfigResp{Valid: true, Warnings: warnings})
}

// handleApplyConfig validates, atomically writes, and live-reloads a submitted aegis.yaml payload.
func (h *Handler) handleApplyConfig(w http.ResponseWriter, r *http.Request, _ apiState) {
	if h.applyConfig == nil {
		writeJSON(w, http.StatusServiceUnavailable, applyConfigResp{Applied: false, Error: "config apply unavailable"})
		return
	}
	raw, cfg, release, errCode, errMsg := h.decodeYAMLConfig(w, r, true)
	if errCode != 0 {
		writeJSON(w, errCode, applyConfigResp{Applied: false, Error: errMsg})
		return
	}
	defer release()
	if err := CheckServerOnlyFields(h.state.Load().cfg, cfg); err != nil {
		writeJSON(w, http.StatusBadRequest, applyConfigResp{Applied: false, Error: err.Error()})
		return
	}
	warnings, err := h.applyConfig(raw, cfg)
	if err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, ErrConfigUnavailable) {
			code = http.StatusServiceUnavailable
		}
		writeJSON(w, code, applyConfigResp{Applied: false, Error: err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, applyConfigResp{Applied: true, Warnings: warnings})
}
