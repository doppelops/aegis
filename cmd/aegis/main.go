// Command aegis runs the Aegis edge bot-mitigation reverse proxy.
package main

//go:generate go run docgen.go

import (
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
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/doppelops/aegis/internal/behavior"
	"github.com/doppelops/aegis/internal/challenge"
	"github.com/doppelops/aegis/internal/config"
	cfExporter "github.com/doppelops/aegis/internal/exporters/cloudflare"
	csExporter "github.com/doppelops/aegis/internal/exporters/crowdsec"
	"github.com/doppelops/aegis/internal/feeds"
	"github.com/doppelops/aegis/internal/feeds/crowdsec"
	"github.com/doppelops/aegis/internal/feeds/webbotauth"
	"github.com/doppelops/aegis/internal/identity"
	"github.com/doppelops/aegis/internal/ingress/admin"
	"github.com/doppelops/aegis/internal/ingress/forwardauth"
	"github.com/doppelops/aegis/internal/ingress/listener"
	"github.com/doppelops/aegis/internal/ingress/proxy"
	"github.com/doppelops/aegis/internal/policy"
	"github.com/doppelops/aegis/internal/store"
	"github.com/doppelops/aegis/internal/store/bbolt"
	redisstore "github.com/doppelops/aegis/internal/store/redis"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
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

func main() {
	if err := runCLI(os.Args[1:], os.Getenv, os.Stdout, os.Stderr); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		fmt.Fprintf(os.Stderr, "aegis: %v\n", err)
		os.Exit(1)
	}
}

func runCLI(args []string, getenv func(string) string, stdout, stderr io.Writer) error {
	if len(args) > 0 {
		switch args[0] {
		case "keygen":
			return runKeygen(args[1:], stdout, stderr)
		case "version":
			return runVersion(args[1:], stdout, stderr)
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
	configPath    string
	bootCfg       config.Config
	liveCfg       config.Config
	eng           *engine.Engine
	feedStore     *feeds.Store
	webBotAuth    *webbotauth.Verifier
	crowdSec      *crowdsec.Provider
	crowdSecExp   *csExporter.Exporter
	cloudflareExp *cfExporter.Exporter
	behavior      *behavior.Engine
	loadTracker   *behavior.LoadTracker
	policy        *policy.Evaluator
	tokenCodec    *challenge.HS256Codec
	challenger    *challenge.Challenger
	idExt         *identity.Extractor
	stateStore    engine.StateStore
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
	adminDigests, err := admin.LoadBearerTokens(bootCfg.Server.Admin.TokenEnv, bootCfg.Server.Admin.TokenFile)
	if err != nil {
		return err
	}
	ring, bus, csExp, cfExp, err := newEventBusWithExporters(bootCfg, metrics, logger)
	if err != nil {
		return err
	}
	// Detached from ctx so events published while draining in-flight requests are still delivered;
	// the deferred Stop runs after all servers have shut down.
	defer bus.Start(context.WithoutCancel(ctx))()
	rt, err := buildProxy(ctx, bootCfg, metrics, logger, bus)
	if err != nil {
		return err
	}
	rt.attachRuntime(cfg.configPath, watcher, csExp, cfExp)
	defer rt.close()
	adminLn, proxyLn, err := openListeners(bootCfg.Server.AdminListen, bootCfg.Server.Listen, bootCfg.Server.AdminMTLSEnabled(), hooks.listen)
	if err != nil {
		return err
	}
	proxySrv := newHTTPServer(rt.publicHandler, logger)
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
	adminHandler := admin.New(metrics, admin.Options{
		Store: rt.stateStore, Config: bootCfg, BearerDigests: adminDigests, Engine: rt.eng, Events: ring,
		ValidateConfig:    func(c config.Config) error { return dryRunValidateConfig(bootCfg, c) },
		ApplyConfig:       rt.applyConfigHook(),
		MTLS:              rt.adminMTLS,
		OnDecisionDeleted: func(s engine.Scope, k string) { rt.behavior.ClearKey(s, k); cfExp.ClearKey(s, k) },
		OnDecisionChanged: cfExp.TriggerSync,
	})
	rt.adminHandler = adminHandler
	adminSrv, unixSrv := newHTTPServer(adminHandler, logger), newAdminUnixServer(adminHandler, logger)
	if hooks.onListen != nil {
		hooks.onListen(proxyLn.Addr().String(), adminLn.Addr().String())
	}

	errCh := make(chan error, 3)
	go serve(proxySrv, proxyLn, errCh)
	go serve(adminSrv, adminLn, errCh)
	go serve(unixSrv, unixLn, errCh)
	logger.Info("aegis started", "version", version, "listen", proxyLn.Addr().String(), "admin_listen", adminLn.Addr().String(),
		"admin_unix_socket", bootCfg.Server.Admin.UnixSocket, "tls", bootCfg.Server.TLS.Enabled)

	serveErr := rt.waitForShutdown(ctx, stop, hooks, errCh)

	adminHandler.SetReady(false)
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

func wrapProxyListener(cfg config.Config, proxyLn net.Listener, proxySrv *http.Server, metrics *telemetry.Metrics, logger *slog.Logger) (net.Listener, *listener.ProxyProtoListener, *listener.TLSListener, error) {
	var ppLn *listener.ProxyProtoListener
	if cfg.Identity.ProxyProtocol {
		var err error
		ppLn, err = listener.NewProxyProtoListener(proxyLn, cfg.Identity.TrustedProxies, func(peer net.Addr, rejErr error) {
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
	return nil, preSnaps
}

// applyRemoteConfig serves PUT /api/v1/config: prepares all components first, writes rawYAML atomically to
// rt.configPath (refusing symlinks/read-only mounts without mutating in-memory state), then commits live state.
func (rt *runtimeState) applyRemoteConfig(raw []byte, nextCfg config.Config) ([]string, error) {
	rt.reloadMu.Lock()
	defer rt.reloadMu.Unlock()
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
	return warnings, nil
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
	commitTemplates, err := rt.challenger.PrepareTemplates(nextCfg.Challenge.TemplatesDir)
	if err != nil {
		return nil, nil, err
	}
	adminDigests, err := admin.LoadBearerTokens(nextCfg.Server.Admin.TokenEnv, nextCfg.Server.Admin.TokenFile)
	if err != nil {
		return nil, nil, err
	}
	commitCore, commitForwardAuth, err := rt.prepareIngressReload(snap)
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
		if rt.adminHandler != nil {
			rt.adminHandler.UpdateState(nextCfg, adminDigests)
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
	commitWBA, err := rt.webBotAuth.PrepareReload(nextCfg.WebBotAuth)
	if err != nil {
		return nil, err
	}
	commitCS, err := rt.crowdSec.PrepareReload(nextCfg.CrowdSec)
	if err != nil {
		return nil, err
	}
	commitCSExp, commitCFExp := func() {}, func() {}
	if rt.crowdSecExp != nil {
		if commitCSExp, err = rt.crowdSecExp.PrepareReload(nextCfg.CrowdSec); err != nil {
			return nil, err
		}
	}
	if rt.cloudflareExp != nil {
		if commitCFExp, err = rt.cloudflareExp.PrepareReload(nextCfg.Cloudflare); err != nil {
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
	return func() { commitPolicy(); commitFeeds(); commitWBA(); commitCS(); commitCSExp(); commitCFExp(); commitBehavior(); commitLoad() }, nil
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
		if commitPP, err = rt.ppLn.PrepareReload(nextCfg.Identity.TrustedProxies); err != nil {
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

func newEventBusWithExporters(cfg config.Config, metrics *telemetry.Metrics, logger *slog.Logger) (*admin.EventRing, *engine.EventBus, *csExporter.Exporter, *cfExporter.Exporter, error) {
	ring := admin.NewEventRing(cfg.Server.Admin.MaxRecentEvents)
	csExp, err := csExporter.New(cfg.CrowdSec, csExporter.Options{
		OnPushed: metrics.IncCrowdSecAlertPushed,
		OnError: func(csErr error) {
			metrics.IncCrowdSecError()
			logger.Warn("crowdsec outbound alert push failed", "error", csErr)
		},
	})
	if err != nil {
		return nil, nil, nil, nil, err
	}
	cfExp, err := cfExporter.New(cfg.Cloudflare, cfExporter.Options{
		OnAction: func(action, mode string) {
			metrics.IncCloudflareAction(action, mode)
			logger.Info("cloudflare edge exporter reconciled", "action", action, "mode", mode)
		},
		OnError: func(cfErr error) {
			metrics.IncCloudflareError()
			logger.Warn("cloudflare edge exporter sync failed; retrying with backoff", "error", cfErr)
		},
	})
	if err != nil {
		return nil, nil, nil, nil, err
	}
	return ring, engine.NewEventBus(0, metrics.IncEventsDropped, ring, csExp, cfExp), csExp, cfExp, nil
}

func (rt *runtimeState) attachRuntime(configPath string, watcher *fileWatcher, csExp *csExporter.Exporter, cfExp *cfExporter.Exporter) {
	cfExp.SetStore(rt.stateStore)
	rt.configPath, rt.watcher, rt.watchSyncCh, rt.crowdSecExp, rt.cloudflareExp = configPath, watcher, make(chan struct{}, 1), csExp, cfExp
}

func (rt *runtimeState) startBackground(ctx context.Context) func() {
	stopBehavior := rt.behavior.Start(context.WithoutCancel(ctx))
	stopFeeds := rt.feedStore.Start(ctx)
	stopWBA := rt.webBotAuth.Start(ctx)
	stopCS := rt.crowdSec.Start(ctx)
	stopCSExp, stopCFExp := func() {}, func() {}
	if rt.crowdSecExp != nil {
		stopCSExp = rt.crowdSecExp.Start(ctx)
	}
	if rt.cloudflareExp != nil {
		stopCFExp = rt.cloudflareExp.Start(ctx)
	}
	return func() {
		stopCFExp()
		stopCSExp()
		stopCS()
		stopWBA()
		stopFeeds()
		stopBehavior()
	}
}

func (rt *runtimeState) close() {
	_ = rt.idExt.Close()
	_ = rt.stateStore.Close()
}

func newFeedProviders(cfg config.Config, metrics *telemetry.Metrics, logger *slog.Logger) (*feeds.Store, *webbotauth.Verifier, *crowdsec.Provider, error) {
	feedStore, err := feeds.NewWithOptions(cfg.Feeds, feeds.Options{
		OnRefreshErr: func(feed string, refreshErr error) {
			metrics.IncFeedRefreshError(feed)
			logger.Warn("remote feed refresh failed; retaining previous snapshot", "feed", feed, "error", refreshErr)
		},
		OnFeedEntries: metrics.SetFeedEntries,
	})
	if err != nil {
		return nil, nil, nil, err
	}
	wba, err := webbotauth.New(cfg.WebBotAuth, webbotauth.Options{
		OnVerify: metrics.ObserveWebBotAuth,
		OnRefreshErr: func(dir string, refreshErr error) {
			metrics.IncWebBotAuthRefreshError(dir)
			logger.Warn("web_bot_auth directory refresh failed; retaining previous keys", "directory", dir, "error", refreshErr)
		},
	})
	if err != nil {
		return nil, nil, nil, err
	}
	cs, err := crowdsec.New(cfg.CrowdSec, crowdsec.Options{
		OnError: func(csErr error) {
			metrics.IncCrowdSecError()
			logger.Warn("crowdsec LAPI poll failed; retaining unexpired cached decisions", "error", csErr)
		},
		OnDecisions: metrics.SetCrowdSecDecisions,
	})
	if err != nil {
		return nil, nil, nil, err
	}
	return feedStore, wba, cs, nil
}

func buildProxy(ctx context.Context, cfg config.Config, metrics *telemetry.Metrics, logger *slog.Logger, bus *engine.EventBus) (*runtimeState, error) {
	feedStore, wba, cs, err := newFeedProviders(cfg, metrics, logger)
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
	idExt, err := identity.New(cfg.Identity)
	if err != nil {
		return nil, err
	}
	st, err := openStateStore(ctx, cfg.Store, metrics, logger)
	if err != nil {
		_ = idExt.Close()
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
		_ = idExt.Close()
		_ = st.Close()
		return nil, err
	}
	loadTracker, err := behavior.NewLoadTracker(engine.SystemClock{}, cfg.Scoring.LoadBackpressure, metrics.SetLoadBackpressure)
	if err != nil {
		_ = idExt.Close()
		_ = st.Close()
		return nil, err
	}
	// Manual operator Deny in StateStore runs ahead of safelist feeds and Web Bot Auth, then Feeds -> WebBotAuth -> CrowdSec -> Automated StateStore -> Behavior -> Load -> Policy (docs/CONFIG.md §3).
	eng := engine.New(engine.SystemClock{}, pol, store.NewDecisionProvider(st), feedStore, wba, cs, store.NewAutomatedDecisionProvider(st), beh, loadTracker)
	chal := challenge.NewChallenger(tokenCodec, challenge.NewNonceCache(engine.SystemClock{}, 0, metrics.IncNonceCacheFull), metrics, cfg.Challenge)
	commitTemplates, err := chal.PrepareTemplates(cfg.Challenge.TemplatesDir)
	if err != nil {
		_ = idExt.Close()
		_ = st.Close()
		return nil, err
	}
	chal.SetRedirectConfig(cfg.Server.ForwardAuth.ChallengeBaseURL, cfg.Server.ForwardAuth.AllowedRedirectHosts)
	snap := cfg.ToRuntimeSnapshot()
	if err := eng.Reload(snap); err != nil {
		_ = idExt.Close()
		_ = st.Close()
		return nil, err
	}
	px, fa, pub, err := buildPublicHandlers(cfg, eng, idExt, metrics, logger, bus, chal, beh, loadTracker.RecordLatency, snap)
	if err != nil {
		_ = idExt.Close()
		_ = st.Close()
		return nil, err
	}
	commitChallenge()
	commitTemplates()
	metrics.SetBuildInfo(version, commit)
	metrics.SetConfigReloadSuccess(time.Now())
	return &runtimeState{
		bootCfg: cfg, liveCfg: cfg, eng: eng, feedStore: feedStore, webBotAuth: wba, crowdSec: cs, behavior: beh, loadTracker: loadTracker, policy: pol, tokenCodec: tokenCodec, challenger: chal, stateStore: st, idExt: idExt,
		proxyHandler: px, faHandler: fa, publicHandler: pub, metrics: metrics, logger: logger,
	}, nil
}

func buildPublicHandlers(cfg config.Config, eng *engine.Engine, idExt *identity.Extractor, metrics *telemetry.Metrics, logger *slog.Logger, bus *engine.EventBus, chal engine.Challenger, rec engine.OutcomeRecorder, onLatency func(time.Duration), snap engine.RuntimeSnapshot) (*proxy.Handler, *forwardauth.Handler, http.Handler, error) {
	var px *proxy.Handler
	var fa *forwardauth.Handler
	var err error
	if cfg.Server.Mode == "proxy" || cfg.Server.Mode == "both" {
		opts := proxy.Options{DialTimeout: cfg.Server.Proxy.DialTimeout.Duration(), ResponseHeaderTimeout: cfg.Server.Proxy.ResponseHeaderTimeout.Duration(), EventBus: bus, Challenger: chal, Recorder: rec, OnOriginLatency: onLatency, AccessLog: cfg.Server.AccessLog}
		px, err = proxy.New(eng, idExt, metrics, logger, opts)
		if err == nil {
			err = px.Reload(snap)
		}
		if err != nil {
			return nil, nil, nil, err
		}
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
		MaxHeaderBytes:    1 << 20,
	}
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
