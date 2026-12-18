// Package aegiscmd is the whole aegis command (flags, config, wiring, reload), importable so a program
// that adds plugins can run Aegis without a copy of this code. cmd/aegis is a thin main around Main.
package aegiscmd

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/netutil"

	"github.com/doppelops/aegis/internal/alerts"
	"github.com/doppelops/aegis/internal/behavior"
	"github.com/doppelops/aegis/internal/challenge"
	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/feeds"
	"github.com/doppelops/aegis/internal/feeds/poppy"
	"github.com/doppelops/aegis/internal/feeds/webbotauth"
	"github.com/doppelops/aegis/internal/identity"
	"github.com/doppelops/aegis/internal/ingress"
	"github.com/doppelops/aegis/internal/ingress/admin"
	"github.com/doppelops/aegis/internal/ingress/forwardauth"
	"github.com/doppelops/aegis/internal/ingress/listener"
	"github.com/doppelops/aegis/internal/ingress/proxy"
	"github.com/doppelops/aegis/internal/integrations/cloudflare"
	"github.com/doppelops/aegis/internal/policy"
	"github.com/doppelops/aegis/internal/reputation"
	"github.com/doppelops/aegis/internal/store"
	"github.com/doppelops/aegis/internal/store/bbolt"
	redisstore "github.com/doppelops/aegis/internal/store/redis"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
	"github.com/doppelops/aegis/pkg/plugin"
)

type cliConfig struct {
	configPath      string
	showVersion     bool
	explicitFlags   []string
	listen          string
	adminListen     string
	upstream        string
	drainDelay      time.Duration
	shutdownTimeout time.Duration
	logFormat       string
}

type runHooks struct {
	logOut    io.Writer
	listen    func(network, address string) (net.Listener, error)
	onListen  func(proxyAddr, adminAddr string)
	reloadCh  <-chan struct{}
	watchTick <-chan time.Time
	onPoll    func()
	onReload  func()
	waitDrain func(d time.Duration)
}

// Build is the release metadata a program passes to Main (set with -ldflags in its own package main).
type Build struct {
	Version, Commit, Date string
}

// Main runs the aegis command with args (without the program name) and returns the exit status. A
// program built on Aegis calls it from its own main after importing the packages that register its
// plugins (see package github.com/doppelops/aegis/pkg/plugin); cmd/aegis is exactly that, with none.
func Main(args []string, b Build) int {
	version, commit, date = cmp.Or(b.Version, version), cmp.Or(b.Commit, commit), cmp.Or(b.Date, date)
	if err := runCLI(args, os.Getenv, os.Stdout, os.Stderr); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(os.Stderr, "aegis: %v\n", err)
		return 1
	}
	return 0
}

func runCLI(args []string, getenv func(string) string, stdout, stderr io.Writer) error {
	if len(args) > 0 {
		switch args[0] {
		case "keygen":
			return runKeygen(args[1:], stdout, stderr)
		case "cloudflare":
			return errCloudflareSetupRemoved
		case "version":
			return runVersion(args[1:], stdout, stderr)
		case "validate":
			return runValidate(args[1:], getenv, stdout, stderr)
		case "init-config":
			return runInitConfig(args[1:], stdout, stderr)
		}
	}
	cfg, err := parseFlags(args, getenv, stderr)
	if err != nil {
		return err
	}
	if cfg.showVersion {
		return runVersion(nil, stdout, stderr)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	// Keep SIGHUP captured through shutdown drain so a late reload never terminates in-flight requests.
	reloadCh, stopHUP := startSIGHUPForwarder()
	defer stopHUP()
	return run(ctx, stop, cfg, runHooks{reloadCh: reloadCh})
}

func startSIGHUPForwarder() (<-chan struct{}, func()) {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGHUP)
	reloadCh := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-done:
				return
			case <-sigCh:
				select {
				case reloadCh <- struct{}{}:
				default:
				}
			}
		}
	}()
	return reloadCh, func() {
		signal.Stop(sigCh)
		close(done)
	}
}

func parseFlags(args []string, getenv func(string) string, stderr io.Writer) (cliConfig, error) {
	def := config.Default()
	var cfg cliConfig
	fs := flag.NewFlagSet("aegis", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&cfg.configPath, "config", getenv("AEGIS_CONFIG"), "path to aegis.yaml (or AEGIS_CONFIG)")
	fs.StringVar(&cfg.listen, "listen", def.Server.Listen, "public proxy listen address")
	fs.StringVar(&cfg.adminListen, "admin-listen", def.Server.AdminListen, "internal admin listen address (loopback only)")
	fs.StringVar(&cfg.upstream, "upstream", "http://127.0.0.1:3000", "default upstream origin URL")
	fs.DurationVar(&cfg.drainDelay, "drain-delay", def.Server.DrainDelay.Duration(), "pause after /readyz flips to 503 before draining")
	fs.DurationVar(&cfg.shutdownTimeout, "shutdown-timeout", def.Server.ShutdownTimeout.Duration(), "graceful HTTP shutdown timeout")
	fs.StringVar(&cfg.logFormat, "log-format", def.Server.LogFormat, "log format: json or text")
	fs.BoolVar(&cfg.showVersion, "version", false, "print build version and exit")
	if err := fs.Parse(args); err != nil {
		return cliConfig{}, err
	}
	if fs.NArg() > 0 {
		return cliConfig{}, fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	var configFlagSet bool
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "config" {
			configFlagSet = true
		} else {
			cfg.explicitFlags = append(cfg.explicitFlags, f.Name)
		}
	})
	if configFlagSet && cfg.configPath == "" {
		return cliConfig{}, errors.New("--config must not be empty")
	}
	return cfg, nil
}

type runtimeState struct {
	siteMonitor   *ingress.SiteMonitor
	configPath    string
	bootCfg       config.Config
	liveCfg       config.Config
	eng           *engine.Engine
	feedStore     *feeds.Store
	webBotAuth    *webbotauth.Verifier
	poppy         *poppy.Verifier
	cloudflare    *cloudflare.Client
	alerts        *alerts.Dispatcher
	behavior      *behavior.Engine
	loadTracker   *behavior.LoadTracker
	policy        *policy.Evaluator
	tokenCodec    *challenge.HS256Codec
	challenger    *challenge.Challenger
	plugins       *plugin.Set // built once at start-up; reloads keep them
	panels        []plugin.Panel
	idExt         *identity.Extractor
	stateStore    engine.StateStore
	bus           *engine.EventBus // for settings a reload changes
	proxyHandler  *proxy.Handler
	faHandler     *forwardauth.Handler
	publicHandler http.Handler
	adminHandler  *admin.Handler
	adminMTLS     *admin.MTLSListener
	ppLn          *listener.ProxyProtoListener
	tlsLn         *listener.TLSListener
	metrics       *telemetry.Metrics
	logger        *slog.Logger
	watcher       *fileWatcher
	watchSyncCh   chan struct{}
	reloadMu      sync.Mutex
	setIngested   func(engine.IngestedPolicy) // applies events.history.ingested on reload
	setSiteHosts  func([]string)              // tells the history the operator's hosts on reload
	repSender     *reputation.Sender          // nil when reputation is off or hub_url is empty
}

func run(ctx context.Context, stop context.CancelFunc, cfg cliConfig, hooks runHooks) error {
	preCfgSnaps := snapshotConfigPreRead(cfg.configPath)
	bootCfg, err := resolveConfig(cfg)
	if err != nil {
		return err
	}
	// Snapshot all watched files BEFORE reading secrets/keys/feeds/certs so edits during startup are never lost.
	watcher := newFileWatcher(cfg.configPath, bootCfg, preCfgSnaps)
	logger := telemetry.NewLogger(bootCfg.Server.LogFormat, hooks.logOut)
	metrics := telemetry.NewMetrics()
	adminDigests, readDigests, cfClient, err := loadCredentials(bootCfg)
	if err != nil {
		return err
	}
	ring, bus, evStores, err := newEventBusWithSinks(bootCfg, hooks.logOut, metrics, logger)
	if err != nil {
		return err
	}
	// Detached from ctx so events published while draining in-flight requests are still delivered;
	// the deferred stop runs after all servers have shut down, then flushes history and outputs.
	defer evStores.startBus(context.WithoutCancel(ctx), bus, logger)()
	rt, err := buildProxy(ctx, bootCfg, metrics, logger, bus, evStores.reputationReader())
	if err != nil {
		return err
	}
	defer rt.close()
	if err := rt.attachRuntime(cfg.configPath, watcher, evStores, cfClient); err != nil {
		return err
	}
	adminLn, proxyLn, err := openListeners(bootCfg.Server.AdminListen, bootCfg.Server.Listen, bootCfg.Server.AdminMTLSEnabled(), hooks.listen)
	if err != nil {
		return err
	}
	proxySrv, proxyLn := newPublicServer(bootCfg.Server, rt.publicHandler, proxyLn, logger)
	proxyLn, rt.ppLn, rt.tlsLn, err = wrapProxyListener(bootCfg, proxyLn, proxySrv, metrics, logger)
	var unixLn net.Listener
	if err == nil {
		adminLn, rt.adminMTLS, unixLn, err = wrapAdminListeners(bootCfg, adminLn)
	}
	if err != nil {
		_ = errors.Join(adminLn.Close(), proxyLn.Close())
		return err
	}
	// Registered after rt.close so LIFO stops remote feeds and drains queued auto-bans before bbolt closes.
	defer rt.startBackground(ctx)()
	rt.adminHandler = admin.New(metrics, admin.Options{
		Store: rt.stateStore, Config: bootCfg, BearerDigests: adminDigests, ReadBearerDigests: readDigests, Engine: rt.eng, Events: ring, History: evStores.historyOr(ring), PublishEvent: bus.Publish, LookupIP: rt.idExt.LookupIPInfo, IsDatacenter: rt.feedStore.IsDatacenter,
		ValidateConfig:    func(c config.Config) error { return dryRunValidateConfig(bootCfg, c) },
		ApplyConfig:       rt.applyConfigHook(),
		ManageConfig:      rt.manageConfigHook(),
		MTLS:              rt.adminMTLS,
		OnDecisionDeleted: rt.behavior.ClearKey,
		Monitor:           rt.siteMonitor,
		Integrations:      rt.integrationsStatus,
		TestIntegration:   rt.testIntegration,
		Panels:            rt.panels,
		Enrichers:         rt.plugins.Enrichers,
		Version:           version,
		Commit:            commit,
	})
	adminSrv, unixSrv := newHTTPServer(rt.adminHandler, logger), newAdminUnixServer(rt.adminHandler, logger)
	if hooks.onListen != nil {
		hooks.onListen(proxyLn.Addr().String(), adminLn.Addr().String())
	}

	errCh := make(chan error, 3)
	go serve(proxySrv, proxyLn, errCh)
	go serve(adminSrv, adminLn, errCh)
	go serve(unixSrv, unixLn, errCh)
	logStarted(logger, bootCfg, proxyLn.Addr(), adminLn.Addr())

	serveErr := rt.waitForShutdown(ctx, stop, hooks, errCh)

	rt.adminHandler.SetReady(false)
	drainDelay, shutdownTimeout := rt.shutdownTimeouts()
	logger.Info("shutting down", "drain_delay", drainDelay)
	waitDrain(hooks.waitDrain, drainDelay)

	shutCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	// End SSE streams first: Shutdown waits for active connections, and streams never go idle.
	ring.Close()
	// Closing the Unix listener (via Shutdown) also unlinks the socket file.
	return errors.Join(serveErr, proxySrv.Shutdown(shutCtx), adminSrv.Shutdown(shutCtx), unixSrv.Shutdown(shutCtx))
}

// loadAdminTokens reads full-access and read-only Control API bearer tokens.
func loadAdminTokens(cfg config.Config) ([][32]byte, [][32]byte, error) {
	digests, err := admin.LoadBearerTokens(cfg.Server.Admin.TokenEnv, cfg.Server.Admin.TokenFile)
	if err != nil {
		return nil, nil, err
	}
	readDigests, err := admin.LoadBearerTokens(cfg.Server.Admin.ReadTokensEnv, cfg.Server.Admin.ReadTokensFile)
	if err != nil {
		return nil, nil, err
	}
	return digests, readDigests, nil
}

// loadCredentials reads full and read-only admin bearer tokens and builds the read-only Cloudflare client.
func loadCredentials(cfg config.Config) ([][32]byte, [][32]byte, *cloudflare.Client, error) {
	digests, readDigests, err := loadAdminTokens(cfg)
	if err != nil {
		return nil, nil, nil, err
	}
	cf, err := cloudflare.New(cfg.Cloudflare, nil)
	if err != nil {
		return nil, nil, nil, err
	}
	return digests, readDigests, cf, nil
}

func wrapProxyListener(cfg config.Config, proxyLn net.Listener, proxySrv *http.Server, metrics *telemetry.Metrics, logger *slog.Logger) (net.Listener, *listener.ProxyProtoListener, *listener.TLSListener, error) {
	var ppLn *listener.ProxyProtoListener
	if cfg.Identity.ProxyProtocol {
		var err error
		ppLn, err = listener.NewProxyProtoListener(proxyLn, config.ExpandTrustedProxies(cfg.Identity.TrustedProxies), func(peer net.Addr, rejErr error) {
			reason := "invalid_header"
			if errors.Is(rejErr, listener.ErrUntrustedProxyPeer) {
				reason = "untrusted_peer"
			}
			metrics.IncProxyProtocolRejected(reason)
			logger.Debug("rejected PROXY protocol v2 connection", "peer", peer, "reason", reason, "error", rejErr)
		})
		if err != nil {
			return proxyLn, nil, nil, err
		}
		proxyLn = ppLn
	}
	if !cfg.Server.TLS.Enabled {
		return proxyLn, ppLn, nil, nil
	}
	tlsLn, err := listener.NewTLSListener(proxyLn, cfg.Server.TLS.CertFile, cfg.Server.TLS.KeyFile)
	if err != nil {
		return proxyLn, ppLn, nil, err
	}
	proxySrv.ConnContext = tlsLn.ConnContext
	return tlsLn, ppLn, tlsLn, nil
}

func snapshotConfigPreRead(configPath string) map[string]fileFingerprint {
	if configPath == "" {
		return nil
	}
	clean := filepath.Clean(configPath)
	return map[string]fileFingerprint{clean: fingerprintFile(clean)}
}

func (rt *runtimeState) waitForShutdown(ctx context.Context, stop context.CancelFunc, hooks runHooks, errCh <-chan error) error {
	rt.reloadMu.Lock()
	watcher := rt.watcher
	if watcher == nil {
		watcher = newFileWatcher(rt.configPath, rt.liveCfg, nil)
	}
	var ticker *time.Ticker
	tickCh, resetTicker := watchChannel(hooks.watchTick, watcher, &ticker)
	rt.reloadMu.Unlock()
	defer func() {
		if ticker != nil {
			ticker.Stop()
		}
	}()
	for {
		select {
		case <-ctx.Done():
			// Restore default OS signal handling so a second Ctrl-C exits immediately.
			if stop != nil {
				stop()
			}
			return nil
		case serveErr := <-errCh:
			return serveErr
		case <-rt.watchSyncCh:
			rt.reloadMu.Lock()
			tickCh = resetTicker()
			rt.reloadMu.Unlock()
		case <-hooks.reloadCh:
			tickCh = rt.triggerReload(watcher, resetTicker, hooks.onReload)
		case <-tickCh:
			rt.reloadMu.Lock()
			changed := watcher.poll()
			rt.reloadMu.Unlock()
			if changed {
				tickCh = rt.triggerReload(watcher, resetTicker, hooks.onReload)
			}
			if hooks.onPoll != nil {
				hooks.onPoll()
			}
		}
	}
}

func (rt *runtimeState) triggerReload(watcher *fileWatcher, resetTicker func() <-chan time.Time, onReload func()) <-chan time.Time {
	rt.reloadMu.Lock()
	pending, preSnaps := rt.reloadWithPreSnapshotLocked()
	watcher.applySnapshot(rt.configPath, rt.liveCfg, pending, preSnaps)
	tickCh := resetTicker()
	rt.reloadMu.Unlock()
	if onReload != nil {
		onReload()
	}
	return tickCh
}

func watchChannel(injected <-chan time.Time, watcher *fileWatcher, ticker **time.Ticker) (<-chan time.Time, func() <-chan time.Time) {
	reset := func() <-chan time.Time {
		if !watcher.enabled {
			if *ticker != nil {
				(*ticker).Stop()
				*ticker = nil
			}
			return nil
		}
		if injected != nil {
			return injected
		}
		if *ticker != nil {
			(*ticker).Reset(watcher.interval)
			return (*ticker).C
		}
		*ticker = time.NewTicker(watcher.interval)
		return (*ticker).C
	}
	return reset(), reset
}

func (rt *runtimeState) handleReload() {
	rt.reloadMu.Lock()
	defer rt.reloadMu.Unlock()
	_, _ = rt.reloadWithPreSnapshotLocked()
}

// reloadWithPreSnapshotLocked fingerprints configPath before Load and all watched paths before applyReload so edits
// landing mid-reload are never silently lost. On applyReload failure it returns &nextCfg so the watcher retains
// newly referenced K8s Secret/feed paths for automatic recovery.
func (rt *runtimeState) reloadWithPreSnapshotLocked() (*config.Config, map[string]fileFingerprint) {
	if rt.configPath == "" {
		rt.logger.Warn("ignoring SIGHUP reload: no config file configured")
		return nil, nil
	}
	preSnaps := snapshotConfigPreRead(rt.configPath)
	nextCfg, err := config.Load(rt.configPath)
	var loadedCfg *config.Config
	if err == nil {
		loadedCfg = &nextCfg
		if rt.liveCfg.Server.WatchReload || nextCfg.Server.WatchReload {
			preSnaps = snapshotPaths(watchedPaths(rt.configPath, nextCfg), preSnaps)
		}
		err = rt.applyReload(nextCfg)
	}
	if err != nil {
		rt.metrics.IncConfigReloadError()
		rt.logger.Error("config reload failed; keeping previous config", "error", err)
		return loadedCfg, preSnaps
	}
	if changed := config.DiffRestartRequired(rt.bootCfg, nextCfg); len(changed) > 0 {
		rt.logger.Warn("config reload ignored restart-only fields", "fields", changed)
	}
	rt.liveCfg = nextCfg
	rt.logger.Info("config reloaded", "routes", len(nextCfg.Server.Proxy.Routes), "enforcement", nextCfg.Server.Enforcement)
	logConfigWarnings(rt.logger, nextCfg.Lint())
	return nil, preSnaps
}

// applyRemoteConfig serves PUT /api/v1/config: prepares all components first, writes rawYAML atomically to
// rt.configPath (refusing symlinks/read-only mounts without mutating in-memory state), then commits live state.
func (rt *runtimeState) applyRemoteConfig(raw []byte, nextCfg config.Config) ([]string, error) {
	rt.reloadMu.Lock()
	defer rt.reloadMu.Unlock()
	if err := admin.CheckServerOnlyFields(rt.liveCfg, nextCfg); err != nil {
		return nil, err
	}
	return rt.applyConfigLocked(raw, nextCfg)
}

// applyConfigLocked is applyRemoteConfig for a caller that already holds reloadMu.
func (rt *runtimeState) applyConfigLocked(raw []byte, nextCfg config.Config) ([]string, error) {
	if rt.configPath == "" {
		return nil, admin.ErrConfigUnavailable
	}
	if info, err := os.Lstat(rt.configPath); err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %q is not a regular writable file", admin.ErrConfigUnavailable, rt.configPath)
	}
	var preSnaps map[string]fileFingerprint
	if rt.watcher != nil && (rt.liveCfg.Server.WatchReload || nextCfg.Server.WatchReload) {
		preSnaps = snapshotPaths(watchedPaths(rt.configPath, nextCfg), nil)
	}
	commit, abort, err := rt.prepareReload(nextCfg)
	if err != nil {
		rt.metrics.IncConfigReloadError()
		rt.logger.Error("remote config apply failed; keeping previous config", "error", err)
		return nil, err
	}
	defer abort()
	if err := writeConfigAtomic(rt.configPath, raw); err != nil {
		rt.metrics.IncConfigReloadError()
		rt.logger.Error("remote config write failed; keeping previous config", "error", err)
		return nil, fmt.Errorf("%w: %v", admin.ErrConfigUnavailable, err)
	}
	commit()
	rt.liveCfg = nextCfg
	if rt.watcher != nil {
		clean := filepath.Clean(rt.configPath)
		if preSnaps == nil {
			preSnaps = map[string]fileFingerprint{}
		}
		preSnaps[clean] = fingerprintFile(clean)
		rt.watcher.applySnapshot(rt.configPath, rt.liveCfg, nil, preSnaps)
		select {
		case rt.watchSyncCh <- struct{}{}:
		default:
		}
	}
	warnings := config.DiffRestartRequired(rt.bootCfg, nextCfg)
	if len(warnings) > 0 {
		rt.logger.Warn("remote config apply ignored restart-only fields", "fields", warnings)
	}
	rt.logger.Info("config applied via Control API", "routes", len(nextCfg.Server.Proxy.Routes), "enforcement", nextCfg.Server.Enforcement)
	lint := nextCfg.Lint()
	logConfigWarnings(rt.logger, lint)
	return append(warnings, lint...), nil
}

// logStarted logs the config warnings for the boot config, then the started line.
func logStarted(logger *slog.Logger, cfg config.Config, proxyAddr, adminAddr net.Addr) {
	logConfigWarnings(logger, cfg.Lint())
	logReputationSharing(logger, cfg.Reputation)
	logger.Info("aegis started", "version", version, "listen", proxyAddr.String(), "admin_listen", adminAddr.String(),
		"admin_unix_socket", cfg.Server.Admin.UnixSocket, "tls", cfg.Server.TLS.Enabled)
}

func logReputationSharing(logger *slog.Logger, r config.ReputationConfig) {
	switch {
	case !r.Enabled:
	case !r.Share:
		logger.Info("reputation hub sharing disabled", "share", false)
	case r.HubURL == "":
		logger.Info("reputation hub sharing idle (no hub_url configured)", "share", true, "share_eu_ips", r.ShareEUIPs, "opt_out", "reputation.share: false")
	default:
		logger.Info("reputation hub sharing active", "hub_url", r.HubURL, "share_eu_ips", r.ShareEUIPs, "opt_out", "reputation.share: false")
	}
}

// logConfigWarnings logs each config.Lint warning: settings that load but are probably wrong.
func logConfigWarnings(logger *slog.Logger, warnings []string) {
	for _, w := range warnings {
		logger.Warn("config warning", "warning", w)
	}
}

func writeConfigAtomic(path string, data []byte) (err error) {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%q is not a regular writable file", path)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".aegis-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if _, err = tmp.Write(data); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Chmod(info.Mode().Perm()); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// applyReload prepares every reloadable component before committing any, so a failure leaves all state untouched.
func (rt *runtimeState) applyReload(nextCfg config.Config) error {
	commit, abort, err := rt.prepareReload(nextCfg)
	if err != nil {
		return err
	}
	defer abort()
	commit()
	return nil
}

func (rt *runtimeState) applyConfigHook() func([]byte, config.Config) ([]string, error) {
	if rt.configPath == "" {
		return nil
	}
	return rt.applyRemoteConfig
}

func (rt *runtimeState) shutdownTimeouts() (time.Duration, time.Duration) {
	rt.reloadMu.Lock()
	defer rt.reloadMu.Unlock()
	return rt.liveCfg.Server.DrainDelay.Duration(), rt.liveCfg.Server.ShutdownTimeout.Duration()
}

// prepareReload validates and stages every reloadable component without mutating live state.
func (rt *runtimeState) prepareReload(nextCfg config.Config) (commit func(), abort func(), err error) {
	if err = config.CheckReloadCompatible(rt.bootCfg, nextCfg); err != nil {
		return nil, nil, err
	}
	snap := nextCfg.ToRuntimeSnapshot()
	commitListeners, err := rt.prepareListenersReload(nextCfg)
	if err != nil {
		return nil, nil, err
	}
	commitSignals, err := rt.prepareSignalsReload(nextCfg)
	if err != nil {
		return nil, nil, err
	}
	commitIdentity, abortIdentity, err := rt.idExt.PrepareReload(nextCfg.Identity)
	if err != nil {
		return nil, nil, err
	}
	committed := false
	abortFn := func() {
		if !committed {
			abortIdentity()
		}
	}
	defer func() {
		if err != nil {
			abortFn()
		}
	}()
	commitChallenge, err := prepareChallengeReload(rt.tokenCodec, nextCfg, rt.bootCfg.Server.TLS.Enabled, rt.metrics, rt.logger)
	if err != nil {
		return nil, nil, err
	}
	commitTemplates, err := prepareChallengePages(rt.challenger, nextCfg)
	if err != nil {
		return nil, nil, err
	}
	adminDigests, readDigests, err := loadAdminTokens(nextCfg)
	if err != nil {
		return nil, nil, err
	}
	commitCore, commitForwardAuth, err := rt.prepareIngressReload(snap)
	if err != nil {
		return nil, nil, err
	}
	commitFirewall, err := prepareFirewall(rt.proxyHandler, nextCfg)
	if err != nil {
		return nil, nil, err
	}
	return func() {
		committed = true
		commitListeners()
		// Commit Engine before Policy and Feeds so enforce->shadow + new deny rule/blocklist reloads avoid transient 403s.
		commitCore()
		commitSignals()
		commitChallenge()
		commitTemplates()
		rt.challenger.SetConfig(nextCfg.Challenge)
		rt.challenger.SetRedirectConfig(nextCfg.Server.ForwardAuth.ChallengeBaseURL, nextCfg.Server.ForwardAuth.AllowedRedirectHosts)
		commitForwardAuth()
		commitIdentity()
		rt.proxyHandler.SetTraps(nextCfg.Traps, nextCfg.Identity.TrustedProxies)
		commitFirewall()
		rt.applyHistory(nextCfg)
		if rt.adminHandler != nil {
			rt.adminHandler.UpdateState(nextCfg, adminDigests, readDigests)
		}
		rt.metrics.SetConfigReloadSuccess(time.Now())
	}, abortFn, nil
}

func (rt *runtimeState) prepareIngressReload(snap engine.RuntimeSnapshot) (func(), func(), error) {
	commitProxy, commitForwardAuth := func() {}, func() {}
	var err error
	if rt.proxyHandler != nil {
		if commitProxy, err = rt.proxyHandler.PrepareReload(snap); err != nil {
			return nil, nil, err
		}
	}
	if rt.faHandler != nil {
		if commitForwardAuth, err = rt.faHandler.PrepareReload(snap); err != nil {
			return nil, nil, err
		}
	}
	commitEngine, err := rt.eng.PrepareReload(snap)
	if err != nil {
		return nil, nil, err
	}
	return func() { commitProxy(); commitEngine() }, commitForwardAuth, nil
}

// prepareSignalsReload commits policy before feeds/behavior (see the commit-order note in applyReload).
func (rt *runtimeState) prepareSignalsReload(nextCfg config.Config) (func(), error) {
	commitFeeds, err := rt.feedStore.PrepareReload(nextCfg.Feeds)
	if err != nil {
		return nil, err
	}
	commitWBA, err := rt.webBotAuth.PrepareReload(nextCfg.EffectiveWebBotAuth())
	if err != nil {
		return nil, err
	}
	commitPoppy, err := rt.poppy.PrepareReload(nextCfg.Poppy)
	if err != nil {
		return nil, err
	}
	commitCFExp := func() {}
	if rt.cloudflare != nil {
		if commitCFExp, err = rt.cloudflare.PrepareReload(nextCfg.Cloudflare); err != nil {
			return nil, err
		}
	}
	commitAlerts := func() {}
	if rt.alerts != nil {
		if commitAlerts, err = rt.alerts.PrepareReload(nextCfg.Alerts); err != nil {
			return nil, err
		}
	}
	commitBehavior, err := rt.behavior.PrepareReload(nextCfg.Behavior)
	if err != nil {
		return nil, err
	}
	commitLoad, err := rt.loadTracker.PrepareReload(nextCfg.Scoring.LoadBackpressure)
	if err != nil {
		return nil, err
	}
	commitPolicy, err := rt.policy.PrepareReloadChecked(nextCfg.Policies, nextCfg.CheckChallengeKeys)
	if err != nil {
		return nil, err
	}
	return func() {
		commitPolicy()
		commitFeeds()
		commitWBA()
		commitPoppy()
		commitCFExp()
		commitAlerts()
		commitBehavior()
		commitLoad()
	}, nil
}

func (rt *runtimeState) prepareListenersReload(nextCfg config.Config) (func(), error) {
	commitTLS, commitPP, commitAdminMTLS := func() {}, func() {}, func() {}
	if rt.tlsLn != nil && nextCfg.Server.TLS.Enabled {
		var err error
		if commitTLS, err = rt.tlsLn.PrepareReload(nextCfg.Server.TLS.CertFile, nextCfg.Server.TLS.KeyFile); err != nil {
			return nil, err
		}
	}
	if rt.adminMTLS != nil {
		a := nextCfg.Server.Admin
		var err error
		if commitAdminMTLS, err = rt.adminMTLS.PrepareReloadSources(admin.MTLSSources{
			CertFile: a.TLSCertFile, CertEnv: a.TLSCertEnv,
			KeyFile: a.TLSKeyFile, KeyEnv: a.TLSKeyEnv,
			CAFile: a.MTLSClientCAFile, CAEnv: a.MTLSClientCAEnv,
		}); err != nil {
			return nil, err
		}
	}
	if rt.ppLn != nil {
		var err error
		if commitPP, err = rt.ppLn.PrepareReload(config.ExpandTrustedProxies(nextCfg.Identity.TrustedProxies)); err != nil {
			return nil, err
		}
	}
	return func() { commitTLS(); commitAdminMTLS(); commitPP() }, nil
}

// checkStrongBinding evaluates strong token binding against the actually running TLS listener state
// (server.tls.enabled is restart-only) without reading any disk files. Shared by SIGHUP and /config/validate.
func checkStrongBinding(cfg config.Config, tlsActive bool) (bool, error) {
	effective := cfg
	effective.Server.TLS.Enabled = tlsActive
	strong := challenge.ConfigHasStrongBinding(effective)
	if !strong && cfg.Challenge.Token.RequireStrongBinding {
		return false, errors.New("config: challenge.token.require_strong_binding is enabled but no strong bind_fields signal (ja4/asn/ip_prefix) is configured")
	}
	return strong, nil
}

// dryRunValidateConfig checks pure in-memory reload invariants (policy/CEL compilation and
// strong token binding against the booted TLS listener state) without reading disk files or secrets.
func dryRunValidateConfig(bootCfg, nextCfg config.Config) error {
	dryPolicies := nextCfg.Policies
	dryPolicies.AnubisImports = nil
	if _, err := policy.New(dryPolicies); err != nil {
		return err
	}
	_, err := checkStrongBinding(nextCfg, bootCfg.Server.TLS.Enabled)
	return err
}

func prepareChallengeReload(codec *challenge.HS256Codec, cfg config.Config, tlsActive bool, metrics *telemetry.Metrics, logger *slog.Logger) (func(), error) {
	strong, err := checkStrongBinding(cfg, tlsActive)
	if err != nil {
		return nil, err
	}
	commitKeys := codec.Clear
	if cfg.Challenge.Token.SigningKeysFile != "" {
		ks, err := challenge.LoadKeySet(cfg.Challenge.Token.SigningKeysFile)
		if err != nil {
			return nil, err
		}
		if commitKeys, err = codec.PrepareReload(ks); err != nil {
			return nil, err
		}
	}
	return func() {
		commitKeys()
		metrics.SetTokenBindingWeak(!strong)
		if !strong {
			logger.Warn("pass-token binding is header-only; add ip_prefix to challenge.token.bind_fields or enable TLS/JA4/ASN", "bind_fields", cfg.Challenge.Token.BindFields)
		}
	}, nil
}

// prepareChallengePages loads custom templates and branding; commit swaps both in.
func prepareChallengePages(chal *challenge.Challenger, cfg config.Config) (func(), error) {
	commitTemplates, err := chal.PrepareTemplates(cfg.Challenge.TemplatesDir)
	if err != nil {
		return nil, err
	}
	commitBranding, err := chal.PrepareBranding(cfg)
	if err != nil {
		return nil, err
	}
	return func() {
		commitTemplates()
		commitBranding()
	}, nil
}

func resolveConfig(cli cliConfig) (config.Config, error) {
	if cli.configPath != "" {
		if len(cli.explicitFlags) > 0 {
			return config.Config{}, fmt.Errorf("cannot combine --config/AEGIS_CONFIG with explicit flags %v", cli.explicitFlags)
		}
		return config.Load(cli.configPath)
	}
	appCfg := config.Default()
	appCfg.Server.Listen = cli.listen
	appCfg.Server.AdminListen = cli.adminListen
	appCfg.Server.DrainDelay = config.Duration(cli.drainDelay)
	appCfg.Server.ShutdownTimeout = config.Duration(cli.shutdownTimeout)
	appCfg.Server.LogFormat = cli.logFormat
	appCfg.Server.Proxy.Routes = []config.RouteConfig{
		{Name: "default", Hosts: []string{"*"}, Paths: []string{"/*"}, Upstream: cli.upstream},
	}
	return appCfg, appCfg.Validate()
}

func openStateStore(ctx context.Context, cfg config.StoreConfig, metrics *telemetry.Metrics, logger *slog.Logger) (engine.StateStore, error) {
	switch cfg.Backend {
	case "bbolt":
		return bbolt.Open(cfg.Path, engine.SystemClock{}, func(err error) {
			metrics.IncStoreError()
			logger.Error("bbolt store write failed; serving from in-memory state", "error", err)
		})
	case "redis":
		return openRedisStore(ctx, cfg.Redis, metrics, logger)
	default:
		return store.NewMemory(engine.SystemClock{}, 0), nil
	}
}

func openRedisStore(ctx context.Context, r config.RedisStoreConfig, metrics *telemetry.Metrics, logger *slog.Logger) (engine.StateStore, error) {
	var pass string
	if r.PasswordEnv != "" || r.PasswordFile != "" {
		var err error
		if pass, err = config.ResolveSecret(r.PasswordEnv, r.PasswordFile); err != nil {
			return nil, fmt.Errorf("store.redis password: %w", err)
		}
	}
	tlsCfg, err := buildRedisTLSConfig(r)
	if err != nil {
		return nil, err
	}
	return redisstore.Open(ctx, redisstore.Options{
		Addr: r.Addr, DB: r.DB, Username: r.Username, Password: pass, KeyPrefix: r.KeyPrefix,
		TLSConfig: tlsCfg, DialTimeout: r.DialTimeout.Duration(), IOTimeout: r.IOTimeout.Duration(),
		SyncInterval: r.SyncInterval.Duration(), Clock: engine.SystemClock{},
		OnError: func(err error) {
			metrics.IncStoreError()
			logger.Warn("redis store error; local mirror remains active", "error", err)
		},
		OnFallbackChanged: func(active bool) {
			metrics.SetStoreFallbackActive(active)
			if active {
				logger.Warn("redis store unavailable; serving from local mirror fallback")
			} else {
				logger.Info("redis store reconnected; local mirror reconciled")
			}
		},
	})
}

const maxRedisPEMBytes = 1 << 20

func buildRedisTLSConfig(r config.RedisStoreConfig) (*tls.Config, error) {
	if !r.TLSEnabled {
		return nil, nil
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13}
	if r.TLSCAFile != "" {
		pemData, err := config.ReadBoundedRegularFile(r.TLSCAFile, maxRedisPEMBytes)
		if err != nil {
			return nil, fmt.Errorf("store.redis tls_ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemData) {
			return nil, errors.New("store.redis tls_ca_file: no valid CA certificates found")
		}
		cfg.RootCAs = pool
	}
	if r.TLSCertFile != "" || r.TLSKeyFile != "" {
		certPEM, err := config.ReadBoundedRegularFile(r.TLSCertFile, maxRedisPEMBytes)
		if err != nil {
			return nil, fmt.Errorf("store.redis tls_cert_file: %w", err)
		}
		keyPEM, err := config.ReadBoundedRegularFile(r.TLSKeyFile, maxRedisPEMBytes)
		if err != nil {
			return nil, fmt.Errorf("store.redis tls_key_file: %w", err)
		}
		cert, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, fmt.Errorf("store.redis client cert/key: %w", err)
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	return cfg, nil
}

// newEventBusWithSinks builds the event bus with its sinks: the console ring, webhook alerts, and
// the history and outputs from cfg.Events (stdout receives stdout outputs).
func newEventBusWithSinks(cfg config.Config, stdout io.Writer, metrics *telemetry.Metrics, logger *slog.Logger) (*admin.EventRing, *engine.EventBus, *eventStores, error) {
	evStores, err := newEventStores(cfg, stdout, metrics, logger)
	if err != nil {
		return nil, nil, nil, err
	}
	ring, bus, err := newBusSinks(cfg, metrics, logger, evStores)
	if err != nil {
		return nil, nil, nil, errors.Join(err, evStores.close())
	}
	return ring, bus, evStores, nil
}

func newBusSinks(cfg config.Config, metrics *telemetry.Metrics, logger *slog.Logger, evStores *eventStores) (*admin.EventRing, *engine.EventBus, error) {
	ring := admin.NewEventRing(cfg.Server.Admin.MaxRecentEvents)
	alertDisp, err := alerts.NewDispatcher(cfg.Alerts, alerts.Options{
		Logger:  logger,
		OnDrop:  func() { metrics.IncEventSinkDropped("alerts") },
		OnError: func(error) { metrics.IncEventSinkError("alerts") },
	})
	if err != nil {
		return nil, nil, err
	}
	evStores.alerts = alertDisp
	ring.Seed(evStores.seed)
	sinks := append([]engine.EventSink{ring, alertDisp}, evStores.busSinks()...)
	return ring, engine.NewEventBus(0, metrics.IncEventsDropped, sinks...).RecordRequests(cfg.Events.RecordRequests), nil
}

// attachRuntime hands rt what run opened around it, and collects the plugins' Console panels (the
// event writers are built before the other plugins).
func (rt *runtimeState) attachRuntime(configPath string, watcher *fileWatcher, stores *eventStores, cfClient *cloudflare.Client) error {
	rt.configPath, rt.watcher, rt.watchSyncCh, rt.alerts, rt.cloudflare = configPath, watcher, make(chan struct{}, 1), stores.alerts, cfClient
	rt.setIngested, rt.setSiteHosts, rt.repSender = stores.setIngested, stores.setSiteHosts, stores.repSender
	var err error
	rt.panels, err = plugin.CollectPanels(rt.plugins, stores.plugins)
	return err
}

// applyHistory hands the reloaded event settings (history, request recording, reputation sharing) to what is running.
func (rt *runtimeState) applyHistory(cfg config.Config) {
	rt.bus.RecordRequests(cfg.Events.RecordRequests)
	if rt.setIngested != nil {
		rt.setIngested(cfg.Events.History.IngestedPolicy())
	}
	if rt.setSiteHosts != nil {
		rt.setSiteHosts(cfg.SiteHosts())
	}
	rt.repSender.SetSharing(cfg.Reputation.Share, cfg.Reputation.ShareEUIPs)
}

func (rt *runtimeState) startBackground(ctx context.Context) func() {
	stopBehavior := rt.behavior.Start(context.WithoutCancel(ctx))
	stopGeoIP := rt.idExt.Start(ctx)
	stopFeeds := rt.feedStore.Start(ctx)
	stopWBA := rt.webBotAuth.Start(ctx)
	stopPoppy := rt.poppy.Start(ctx)
	stopRep := rt.repSender.Start(ctx)
	return func() {
		stopRep()
		stopPoppy()
		stopWBA()
		stopFeeds()
		stopGeoIP()
		stopBehavior()
	}
}

// newChallenger builds the challenge handler with plugin verify checks and branding resolvers wired.
func newChallenger(codec *challenge.HS256Codec, metrics *telemetry.Metrics, cfg config.ChallengeConfig, checks []engine.VerifyCheck, branding []engine.BrandingResolver) *challenge.Challenger {
	chal := challenge.NewChallenger(codec, challenge.NewNonceCache(engine.SystemClock{}, 0, metrics.IncNonceCacheFull), metrics, cfg)
	for _, chk := range checks {
		chal.AddVerifyCheck(chk)
	}
	if len(branding) > 0 {
		chal.SetBrandingResolvers(branding)
	}
	return chal
}

func (rt *runtimeState) close() {
	_ = rt.idExt.Close()
	_ = rt.stateStore.Close()
	if err := rt.plugins.Close(); err != nil {
		rt.logger.Warn("closing a plugin failed", "error", err)
	}
}

func newFeedProviders(cfg config.Config, metrics *telemetry.Metrics, logger *slog.Logger) (*feeds.Store, *webbotauth.Verifier, error) {
	feedStore, err := feeds.NewWithOptions(cfg.Feeds, feeds.Options{
		OnRefreshErr: func(feed string, refreshErr error) {
			metrics.IncFeedRefreshError(feed)
			logger.Warn("remote feed refresh failed; retaining previous snapshot", "feed", feed, "error", refreshErr)
		},
		OnFeedEntries: metrics.SetFeedEntries,
	})
	if err != nil {
		return nil, nil, err
	}
	wba, err := webbotauth.New(cfg.EffectiveWebBotAuth(), webbotauth.Options{
		OnVerify: metrics.ObserveWebBotAuth,
		OnRefreshErr: func(dir string, refreshErr error) {
			metrics.IncWebBotAuthRefreshError(dir)
			logger.Warn("web_bot_auth directory refresh failed; retaining previous keys", "directory", dir, "error", refreshErr)
		},
	})
	if err != nil {
		return nil, nil, err
	}
	return feedStore, wba, nil
}

// poppyHTTPClient replaces the Poppy key reader's public-https-only client in tests.
var poppyHTTPClient *http.Client

// newPoppy builds the Personal Agent Protocol session verifier.
func newPoppy(cfg config.PoppyConfig, metrics *telemetry.Metrics, logger *slog.Logger) *poppy.Verifier {
	return poppy.New(cfg, poppy.Options{HTTPClient: poppyHTTPClient, OnResult: metrics.ObservePoppy,
		OnReadErr: func(clientID string, err error) {
			metrics.IncPoppyReadError()
			logger.Warn("poppy: agent keys not read; retaining previous keys", "client_id", clientID, "error", err)
		}})
}

// newIdentity builds the client identity extractor and warns, at most hourly per sender network, when a
// sender outside trusted_proxies supplies a visitor-IP header that is then ignored.
func newIdentity(cfg config.IdentityConfig, metrics *telemetry.Metrics, logger *slog.Logger) (*identity.Extractor, error) {
	idExt, err := identity.NewWithOptions(cfg, identity.GeoIPOptions{
		OnRefresh: func(slot string, buildTime time.Time, sizeBytes int) {
			logger.Info("geoip mmdb loaded", "slot", slot, "build_time", buildTime.Format(time.RFC3339), "bytes", sizeBytes)
		},
		OnRefreshErr: func(slot string, refreshErr error) {
			logger.Warn("geoip mmdb refresh failed; retaining previous database", "slot", slot, "error", refreshErr)
		},
	})
	if err != nil {
		return nil, err
	}
	warner := identity.NewUntrustedHeaderWarner(nil, func(peer netip.Addr, network netip.Prefix, header string) {
		logger.Warn("visitor-IP header from a sender outside identity.trusted_proxies was ignored: if this sender is your proxy or tunnel, add its network to trusted_proxies, otherwise a client is trying to set its own IP",
			"peer", peer.String(), "network", network.String(), "header", header)
	}, metrics.IncUntrustedClientIPHeader)
	idExt.SetUntrustedHeaderHook(warner.Observe)
	return idExt, nil
}

// buildProxy builds the request path. rep, when not nil, is what plugins read as Env.Reputation.
func buildProxy(ctx context.Context, cfg config.Config, metrics *telemetry.Metrics, logger *slog.Logger, bus *engine.EventBus, rep engine.ReputationReader) (*runtimeState, error) {
	feedStore, wba, err := newFeedProviders(cfg, metrics, logger)
	if err != nil {
		return nil, err
	}
	pol, err := policy.NewChecked(cfg.Policies, cfg.CheckChallengeKeys)
	if err != nil {
		return nil, err
	}
	tokenCodec := challenge.NewHS256Codec(engine.SystemClock{})
	commitChallenge, err := prepareChallengeReload(tokenCodec, cfg, cfg.Server.TLS.Enabled, metrics, logger)
	if err != nil {
		return nil, err
	}
	idExt, err := newIdentity(cfg.Identity, metrics, logger)
	if err != nil {
		return nil, err
	}
	st, err := openStateStore(ctx, cfg.Store, metrics, logger)
	if err != nil {
		_ = idExt.Close()
		return nil, err
	}
	var plugins *plugin.Set
	fail := func(err error) (*runtimeState, error) { // undo what was opened so far
		_ = idExt.Close()
		_ = st.Close()
		_ = plugins.Close()
		return nil, err
	}
	beh, err := behavior.New(engine.SystemClock{}, cfg.Behavior, behavior.Options{
		OnEvict:   metrics.IncBehaviorEviction,
		OnTrip:    metrics.IncBehaviorTrip,
		OnAutoBan: metrics.IncBehaviorAutoBan,
		Store:     st,
		OnBanErr: func(banErr error) {
			metrics.IncStoreError()
			if errors.Is(banErr, behavior.ErrBanQueueFull) || errors.Is(banErr, engine.ErrStoreFull) {
				logger.Debug("behavior auto-ban dropped due to queue/cap saturation; in-memory bucket remains active", "error", banErr)
				return
			}
			logger.Warn("behavior auto-ban persistence failed; in-memory bucket remains active", "error", banErr)
		},
	})
	if err != nil {
		return fail(err)
	}
	loadTracker, err := behavior.NewLoadTracker(engine.SystemClock{}, cfg.Scoring.LoadBackpressure, metrics.SetLoadBackpressure)
	if err != nil {
		return fail(err)
	}
	plugins, err = plugin.Build(plugin.Env{Logger: logger, Clock: engine.SystemClock{}, Store: st, Reputation: rep})
	if err != nil {
		return fail(err)
	}
	// Manual operator Deny in StateStore runs ahead of safelist feeds and Web Bot Auth, then Feeds -> WebBotAuth -> Automated StateStore -> Poppy -> Behavior -> Load -> plugins -> Policy (docs/CONFIG.md §3).
	// Poppy follows the automated bans so a verified agent let through (allow_verified) is still banned.
	pop := newPoppy(cfg.Poppy, metrics, logger)
	eng := newEngine(pol, []engine.SignalProvider{store.NewDecisionProvider(st), feedStore, wba, store.NewAutomatedDecisionProvider(st), pop, beh}, loadTracker, plugins)
	chal := newChallenger(tokenCodec, metrics, cfg.Challenge, plugins.Checks, plugins.Branding)
	commitTemplates, err := prepareChallengePages(chal, cfg)
	if err != nil {
		return fail(err)
	}
	chal.SetRedirectConfig(cfg.Server.ForwardAuth.ChallengeBaseURL, cfg.Server.ForwardAuth.AllowedRedirectHosts)
	snap, mon := cfg.ToRuntimeSnapshot(), ingress.NewSiteMonitor(nil)
	if err := eng.Reload(snap); err != nil {
		return fail(err)
	}
	px, fa, pub, err := buildPublicHandlers(cfg, eng, withRequestEnrichers(idExt, plugins.Enrichers), metrics, logger, bus, chal, withPluginRecorders(beh, plugins.Recorders), loadTracker.RecordClientLatency, snap, mon, st, plugins.Responses)
	if err != nil {
		return fail(err)
	}
	commitChallenge()
	commitTemplates()
	metrics.SetBuildInfo(version, commit)
	metrics.SetConfigReloadSuccess(time.Now())
	return &runtimeState{
		bootCfg: cfg, liveCfg: cfg, eng: eng, feedStore: feedStore, webBotAuth: wba, poppy: pop, behavior: beh, loadTracker: loadTracker, policy: pol, tokenCodec: tokenCodec, challenger: chal, stateStore: st, idExt: idExt, plugins: plugins,
		proxyHandler: px, faHandler: fa, publicHandler: pub, metrics: metrics, logger: logger, siteMonitor: mon, bus: bus,
	}, nil
}

func buildPublicHandlers(cfg config.Config, eng *engine.Engine, idExt engine.IdentityExtractor, metrics *telemetry.Metrics, logger *slog.Logger, bus *engine.EventBus, chal engine.Challenger, rec engine.OutcomeRecorder, onLatency func(netip.Prefix, time.Duration), snap engine.RuntimeSnapshot, mon *ingress.SiteMonitor, st engine.StateStore, respObs []engine.ResponseObserver) (*proxy.Handler, *forwardauth.Handler, http.Handler, error) {
	var px *proxy.Handler
	var fa *forwardauth.Handler
	var err error
	if cfg.Server.Mode == "proxy" || cfg.Server.Mode == "both" {
		opts := proxy.Options{DialTimeout: cfg.Server.Proxy.DialTimeout.Duration(), ResponseHeaderTimeout: cfg.Server.Proxy.ResponseHeaderTimeout.Duration(), EventBus: bus, Challenger: chal, Recorder: rec, OnOriginLatency: onLatency, AccessLog: cfg.Server.AccessLog, Monitor: mon, ResponseObservers: respObs}
		px, err = proxy.New(eng, idExt, metrics, logger, opts)
		if err == nil {
			err = px.Reload(snap)
		}
		if err != nil {
			return nil, nil, nil, err
		}
		px.SetBanStore(st)
		px.SetTraps(cfg.Traps, cfg.Identity.TrustedProxies)
		commitFirewall, err := prepareFirewall(px, cfg)
		if err != nil {
			return nil, nil, nil, err
		}
		commitFirewall()
	}
	if cfg.Server.Mode == "forward-auth" || cfg.Server.Mode == "both" {
		faCfg := cfg.Server.ForwardAuth
		fa, err = forwardauth.New(eng, idExt, metrics, logger, forwardauth.Options{
			AuthPath: faCfg.AuthPath, ChallengeBaseURL: faCfg.ChallengeBaseURL, AllowedRedirectHosts: faCfg.AllowedRedirectHosts,
			EventBus: bus, Challenger: chal, Recorder: rec,
		})
		if err != nil {
			return nil, nil, nil, err
		}
	}
	switch cfg.Server.Mode {
	case "forward-auth":
		return nil, fa, fa, nil
	case "both":
		return px, fa, bothModeHandler(px, fa, chal), nil
	default:
		return px, nil, px, nil
	}
}

func bothModeHandler(px *proxy.Handler, fa *forwardauth.Handler, chal engine.Challenger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if canon, err := engine.CanonicalizePath(r.URL.EscapedPath()); err == nil && (canon == fa.AuthPath() || (fa.ChallengeEnabled() && canon == chal.ChallengePath())) {
			fa.ServeHTTP(w, r)
			return
		}
		px.ServeHTTP(w, r)
	})
}

func wrapAdminListeners(cfg config.Config, adminLn net.Listener) (net.Listener, *admin.MTLSListener, net.Listener, error) {
	var mtlsLn *admin.MTLSListener
	if cfg.Server.AdminMTLSEnabled() {
		a := cfg.Server.Admin
		var err error
		if mtlsLn, err = admin.NewMTLSListenerFromSources(adminLn, admin.MTLSSources{
			CertFile: a.TLSCertFile, CertEnv: a.TLSCertEnv,
			KeyFile: a.TLSKeyFile, KeyEnv: a.TLSKeyEnv,
			CAFile: a.MTLSClientCAFile, CAEnv: a.MTLSClientCAEnv,
		}); err != nil {
			return adminLn, nil, nil, err
		}
		adminLn = mtlsLn
	}
	if cfg.Server.Admin.UnixSocket == "" {
		return adminLn, mtlsLn, nil, nil
	}
	unixLn, err := admin.OpenUnixSocket(cfg.Server.Admin.UnixSocket)
	return adminLn, mtlsLn, unixLn, err
}

func openListeners(adminAddr, proxyAddr string, adminMTLS bool, listenFn func(string, string) (net.Listener, error)) (adminLn, proxyLn net.Listener, err error) {
	if listenFn == nil {
		listenFn = net.Listen
	}
	adminLn, err = listenFn("tcp", adminAddr)
	if err != nil {
		return nil, nil, fmt.Errorf("admin listen %s: %w", adminAddr, err)
	}
	if !adminMTLS {
		if err := admin.ValidateLoopbackNetAddr(adminLn.Addr()); err != nil {
			_ = adminLn.Close()
			return nil, nil, err
		}
	}
	proxyLn, err = listenFn("tcp", proxyAddr)
	if err != nil {
		_ = adminLn.Close()
		return nil, nil, fmt.Errorf("listen %s: %w", proxyAddr, err)
	}
	return adminLn, proxyLn, nil
}

func newHTTPServer(h http.Handler, logger *slog.Logger) *http.Server {
	return &http.Server{
		Handler:           h,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
}

// newPublicServer is newHTTPServer with the limits for a listener anyone can reach: how many
// connections it holds and how slowly a request body may arrive.
func newPublicServer(cfg config.ServerConfig, h http.Handler, ln net.Listener, logger *slog.Logger) (*http.Server, net.Listener) {
	if cfg.MaxConnections > 0 {
		ln = netutil.LimitListener(ln, cfg.MaxConnections)
	}
	return newHTTPServer(listener.LimitBodyTime(h, cfg.RequestBodyTimeout.Duration()), logger), ln
}

// newAdminUnixServer marks connections so the 0660 socket permissions authenticate the peer.
func newAdminUnixServer(h http.Handler, logger *slog.Logger) *http.Server {
	srv := newHTTPServer(h, logger)
	srv.ConnContext = admin.WithUnixConn
	return srv
}

// serve runs srv on ln; a nil ln (optional listener not configured) is a no-op.
func serve(srv *http.Server, ln net.Listener, errCh chan<- error) {
	if ln == nil {
		return
	}
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		errCh <- err
	}
}

func waitDrain(fn func(time.Duration), d time.Duration) {
	if d <= 0 {
		return
	}
	if fn != nil {
		fn(d)
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	<-t.C
}

// errCloudflareSetupRemoved answers the removed "aegis cloudflare setup" command.
var errCloudflareSetupRemoved = errors.New("aegis cloudflare setup was removed: Aegis no longer writes to Cloudflare. " +
	"Add the zones to the cloudflare: block yourself and use a read-only token (see docs/CONFIG.md, Cloudflare)")
