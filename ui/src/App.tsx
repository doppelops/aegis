import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  ActionIcon,
  Alert,
  AppShell,
  Badge,
  Box,
  Burger,
  Button,
  Center,
  Divider,
  Group,
  NavLink,
  Paper,
  PasswordInput,
  ScrollArea,
  Stack,
  Text,
  TextInput,
  Title,
  Tooltip,
} from '@mantine/core';
import { useDisclosure } from '@mantine/hooks';
import { notifications } from '@mantine/notifications';
import {
  IconActivity,
  IconBan,
  IconBug,
  IconRobot,
  IconCode,
  IconDashboard,
  IconGavel,
  IconKey,
  IconLock,
  IconLogout,
  IconNetwork,
  IconPlugConnected,
  IconPuzzle,
  IconRoute,
  IconShieldCog,
  IconWorld,
  IconAlertTriangle,
} from '@tabler/icons-react';
import {
  api,
  APIError,
  AegisEvent,
  AuthState,
  CANONICAL_EVENT_KINDS,
  Capabilities,
  ExplainRequest,
  NodeStatus,
  PluginPanel,
  StoredDecision,
} from './api/client';
import { AegisConfig, configToYAML } from './api/configTypes';
import { OverviewPage } from './pages/OverviewPage';
import { EventsPage, EventsPreset } from './pages/EventsPage';
import { DecisionsPage } from './pages/DecisionsPage';
import { ExplainPage } from './pages/ExplainPage';
import { SitesPage, SiteIntent } from './pages/SitesPage';
import { AgentsPage } from './pages/AgentsPage';
import { DomainsPage } from './pages/DomainsPage';
import { PoliciesPage, RuleSeed } from './pages/PoliciesPage';
import { ProtectionPage, ProtectionTab } from './pages/ProtectionPage';
import { ProxyIdentityPage } from './pages/ProxyIdentityPage';
import { IntegrationsPage, IntegrationsTab } from './pages/IntegrationsPage';
import { ConfigPage } from './pages/ConfigPage';
import { PluginsPage } from './pages/PluginsPage';
import { AegisMark } from './components/AegisMark';
import { InstanceLabel, instanceLabel } from './components/InstanceLabel';
import { ThemePicker } from './components/ThemePicker';
import { PasskeysModal } from './components/PasskeysModal';
import { ThrottleCrawlerModal } from './components/ThrottleCrawlerModal';
import { ThemeId } from './themes';
import { isCatchAllHosts } from './utils/catchAll';
import { ThrottleTarget, profileForRoute } from './utils/ruleActions';
import { ConsoleRoute, TabKey, formatHash, parseHash } from './utils/consoleRoute';
import type { RuleDraft } from './utils/ruleBuilder';
import { attentionCount, domainCount, protectedDomains } from './utils/domains';
import { getPasskeyAssertion, passkeySupported } from './utils/webauthn';
import { ACTION_LABELS, DURATIONS, scopeLabel } from './utils/decisions';
import type { DecisionRequest } from './components/RuleActionsMenu';

interface AppProps {
  themeId: ThemeId;
  onThemeChange: (id: ThemeId) => void;
}

const MAX_EVENTS = 500;

const OIDC_ERROR_MESSAGES: Record<string, string> = {
  oidc_denied: 'Single sign-on was cancelled or denied by the identity provider.',
  oidc_state: 'Sign-in session expired or did not match. Please try again.',
  oidc_failed: 'Single sign-on verification failed. Check Console logs for details.',
  access_denied: 'Signed in, but your account is not authorized for Aegis Console.',
};

export function App({ themeId, onThemeChange }: AppProps) {
  const [opened, { toggle, close }] = useDisclosure();
  // The page you are on lives in the address (#events, #protection/feeds) so Back, Forward and Reload work.
  const [initialRoute] = useState<ConsoleRoute>(() => parseHash(window.location.hash));
  const [tab, setTab] = useState<TabKey>(initialRoute.tab);
  const [auth, setAuth] = useState<AuthState | null>(null);
  const [loginUsername, setLoginUsername] = useState('');
  const [loginPassword, setLoginPassword] = useState('');
  const [loginErr, setLoginErr] = useState<string | null>(null);
  const [loginBusy, setLoginBusy] = useState(false);
  const [passkeysOpen, { open: openPasskeys, close: closePasskeys }] = useDisclosure(false);
  const [passkeyBusy, setPasskeyBusy] = useState(false);

  const [status, setStatus] = useState<NodeStatus | null>(null);
  const [caps, setCaps] = useState<Capabilities | null>(null);
  const [liveCfg, setLiveCfg] = useState<AegisConfig | null>(null);
  const [draftCfg, setDraftCfg] = useState<AegisConfig | null>(null);
  const [savingCfg, setSavingCfg] = useState(false);
  const [decisions, setDecisions] = useState<StoredDecision[]>([]);
  const [events, setEvents] = useState<AegisEvent[]>([]);
  const [paused, setPaused] = useState(false);
  const [sseState, setSseState] = useState<'live' | 'reconnecting' | 'disconnected' | 'paused'>('reconnecting');
  const [connError, setConnError] = useState<string | null>(null);
  const seqRef = useRef(1);

  // Cross-page drill-down state
  const [eventsRouteFilter, setEventsRouteFilter] = useState<string>('all');
  const [ruleSeed, setRuleSeed] = useState<RuleSeed | null>(null);
  const [eventsPreset, setEventsPreset] = useState<EventsPreset | null>(null);
  const [selectedProfile, setSelectedProfile] = useState<string>('default');
  const [protectionTab, setProtectionTab] = useState<ProtectionTab>(initialRoute.protection);
  const [integrationsTab, setIntegrationsTab] = useState<IntegrationsTab>(initialRoute.integrations);
  const [siteIntent, setSiteIntent] = useState<SiteIntent>(null);
  const [explainPrefill, setExplainPrefill] = useState<Partial<ExplainRequest> | null>(null);
  const [throttleTarget, setThrottleTarget] = useState<ThrottleTarget | null>(null);

  const liveYAML = useMemo(() => (liveCfg ? configToYAML(liveCfg) : ''), [liveCfg]);
  const draftYAML = useMemo(() => (draftCfg ? configToYAML(draftCfg) : ''), [draftCfg]);
  const isDirty = Boolean(liveCfg && draftCfg && liveYAML !== draftYAML);

  const updateDraft = useCallback((fn: (c: AegisConfig) => void) => {
    setDraftCfg((prev) => {
      if (!prev) return prev;
      const next = structuredClone(prev);
      fn(next);
      return next;
    });
  }, []);

  const discardDraft = useCallback(() => {
    if (liveCfg) {
      setDraftCfg(structuredClone(liveCfg));
      notifications.show({ color: 'gray', title: 'Draft discarded', message: 'Restored settings from live config.' });
    }
  }, [liveCfg]);

  const reloadConfig = useCallback(async () => {
    try {
      const [st, cfg] = await Promise.all([api.getStatus(), api.getConfig()]);
      const typed = cfg as unknown as AegisConfig;
      setStatus(st);
      setLiveCfg(typed);
      setDraftCfg(structuredClone(typed));
    } catch (err) {
      notifications.show({
        color: 'yellow',
        title: 'Refresh warning',
        message: err instanceof Error ? err.message : 'Unable to refresh live config.',
      });
    }
  }, []);

  const loadSnapshot = useCallback(async () => {
    try {
      const [st, cp, decs, evs, cfg] = await Promise.all([
        api.getStatus(),
        api.getCapabilities(),
        api.getDecisions(),
        api.getEvents(200),
        api.getConfig(),
      ]);
      const typed = cfg as unknown as AegisConfig;
      setStatus(st);
      setCaps(cp);
      setDecisions(decs.decisions ?? []);
      setEvents((evs.events ?? []).slice().reverse().map((e) => ({ ...e, _seq: seqRef.current++ })));
      setLiveCfg(typed);
      setDraftCfg(structuredClone(typed));
      setConnError(null);
    } catch (err) {
      if (err instanceof APIError && err.status === 401) {
        api.getAuth().then(setAuth).catch(() => setAuth({ auth_required: true, authenticated: false }));
        return;
      }
      setConnError(err instanceof Error ? err.message : 'Failed to connect to Aegis Control API');
    }
  }, []);

  const refreshDecisions = useCallback(async () => {
    try {
      const res = await api.getDecisions();
      setDecisions(res.decisions ?? []);
    } catch (err) {
      notifications.show({ color: 'red', title: 'Refresh failed', message: String(err) });
    }
  }, []);

  const handleValidateDraft = async () => {
    if (!draftCfg) return;
    setSavingCfg(true);
    try {
      const res = await api.validateConfig(configToYAML(draftCfg));
      const warned = res.valid && Boolean(res.warnings?.length);
      notifications.show({
        color: !res.valid ? 'red' : warned ? 'yellow' : 'teal',
        title: !res.valid ? 'Validation failed' : warned ? 'Valid, with warnings' : 'Config valid',
        message: res.error || (warned ? res.warnings?.join(' · ') : 'Ready to apply cleanly.'),
        autoClose: warned ? false : undefined,
      });
    } catch (err) {
      notifications.show({ color: 'red', title: 'Validation failed', message: err instanceof Error ? err.message : String(err) });
    } finally {
      setSavingCfg(false);
    }
  };

  const handleSaveDraft = async () => {
    if (!draftCfg) return;
    setSavingCfg(true);
    try {
      const res = await api.applyConfig(configToYAML(draftCfg));
      const warned = Boolean(res.warnings?.length);
      notifications.show({
        color: warned ? 'yellow' : 'teal',
        title: 'Settings applied',
        message: warned ? `Applied with warnings: ${res.warnings?.join(' · ')}` : 'Aegis reloaded cleanly.',
        autoClose: warned ? false : undefined,
      });
      await reloadConfig();
    } catch (err) {
      notifications.show({ color: 'red', title: 'Apply failed', message: err instanceof Error ? err.message : String(err) });
    } finally {
      setSavingCfg(false);
    }
  };

  // Keep the address in step with the page. Moving to another page adds a history entry; switching tabs
  // inside the same page (Protection > IP lists) only updates the entry, so Back leaves the page.
  const lastPage = useRef<TabKey | null>(null);
  useEffect(() => {
    const want = formatHash({ tab, protection: protectionTab, integrations: integrationsTab });
    const url = window.location.pathname + window.location.search + want;
    const newPage = lastPage.current !== null && lastPage.current !== tab;
    lastPage.current = tab;
    if (window.location.hash === want) return;
    if (newPage) window.history.pushState(null, '', url);
    else window.history.replaceState(null, '', url);
  }, [tab, protectionTab, integrationsTab]);

  // Back and Forward (and a hand-edited address) move the Console to that page.
  useEffect(() => {
    const onNavigate = () => {
      const r = parseHash(window.location.hash, { tab, protection: protectionTab, integrations: integrationsTab });
      setTab(r.tab);
      setProtectionTab(r.protection);
      setIntegrationsTab(r.integrations);
    };
    window.addEventListener('popstate', onNavigate);
    return () => window.removeEventListener('popstate', onNavigate);
  }, [tab, protectionTab, integrationsTab]);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const errCode = params.get('auth_error');
    if (errCode) {
      setLoginErr(OIDC_ERROR_MESSAGES[errCode] ?? 'Single sign-on could not be completed.');
      params.delete('auth_error');
      const nextQS = params.toString();
      window.history.replaceState(null, '', window.location.pathname + (nextQS ? `?${nextQS}` : '') + window.location.hash);
    }
    api
      .getAuth()
      .then((a) => setAuth(a))
      .catch((err) => setConnError(err instanceof Error ? err.message : 'Unable to reach Aegis Console BFF'));
  }, []);

  const readyToLoad = auth !== null && (!auth.auth_required || auth.authenticated);

  useEffect(() => {
    if (!readyToLoad) return;
    void loadSnapshot();
    const timer = window.setInterval(() => {
      api
        .getStatus()
        .then((st) => {
          setStatus(st);
          setConnError(null);
        })
        .catch((err) => {
          if (err instanceof APIError && err.status === 401) {
            api.getAuth().then(setAuth).catch(() => setAuth({ auth_required: true, authenticated: false }));
          } else {
            setConnError(err instanceof Error ? err.message : 'Status poll failed');
          }
        });
    }, 5000);
    return () => window.clearInterval(timer);
  }, [readyToLoad, loadSnapshot]);

  useEffect(() => {
    if (!readyToLoad) return;
    if (paused) {
      setSseState('paused');
      return;
    }
    setSseState('reconnecting');
    const es = new EventSource('/api/v1/events?stream=1');
    const onFrame = (msg: MessageEvent<string>) => {
      try {
        const ev = JSON.parse(msg.data) as AegisEvent;
        ev._seq = seqRef.current++;
        setEvents((prev) => [ev, ...prev].slice(0, MAX_EVENTS));
      } catch {
        // Ignore malformed frames
      }
    };
    es.onopen = () => setSseState('live');
    es.onerror = () => {
      if (es.readyState === EventSource.CLOSED) {
        setSseState('disconnected');
        api.getAuth().then((a) => setAuth(a)).catch(() => {});
      } else {
        setSseState('reconnecting');
      }
    };
    es.onmessage = onFrame;
    for (const kind of CANONICAL_EVENT_KINDS) {
      es.addEventListener(kind, onFrame as EventListener);
    }
    return () => {
      es.close();
      setSseState('paused');
    };
  }, [readyToLoad, paused]);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoginBusy(true);
    setLoginErr(null);
    try {
      const res = await api.login(loginPassword, auth?.methods?.username_required ? loginUsername.trim() : undefined);
      setAuth(res);
      setLoginPassword('');
      setLoginUsername('');
    } catch (err) {
      setLoginErr(err instanceof Error ? err.message : 'Invalid credentials');
    } finally {
      setLoginBusy(false);
    }
  };

  const handlePasskeyLogin = async () => {
    setPasskeyBusy(true);
    setLoginErr(null);
    try {
      const opts = await api.beginPasskeyLogin();
      const assertion = await getPasskeyAssertion(opts);
      const res = await api.finishPasskeyLogin(assertion);
      setAuth(res);
      setLoginPassword('');
      setLoginUsername('');
    } catch (err) {
      setLoginErr(err instanceof Error ? err.message : 'Passkey authentication failed');
    } finally {
      setPasskeyBusy(false);
    }
  };

  const handleLogout = async () => {
    closePasskeys();
    await api.logout().catch(() => {});
    const nextAuth = await api.getAuth().catch(() => ({ auth_required: true, authenticated: false }));
    setAuth(nextAuth);
  };

  const isAdmin = !auth?.auth_required || auth.role !== 'read-only';
  const canWrite = Boolean(caps?.writable) && isAdmin;
  const canApply = Boolean(caps?.config_writable) && isAdmin;

  const handleDecide = async (d: DecisionRequest) => {
    if (!canWrite) {
      notifications.show({
        color: 'yellow',
        title: 'Read-only mode',
        message: isAdmin ? 'Enable server.admin.writable to manage bans.' : 'Your signed-in role is read-only.',
      });
      return;
    }
    const verb = ACTION_LABELS[d.action];
    const span = d.ttl ? (DURATIONS.find((x) => x.value === d.ttl)?.label ?? d.ttl) : 'permanently';
    try {
      await api.addDecision({ scope: d.scope, key: d.key, action: d.action, ttl: d.ttl || undefined, reason: d.reason });
      notifications.show({
        color: d.action === 'allow' ? 'teal' : d.action === 'pow' ? 'yellow' : 'red',
        title: `${verb}: ${scopeLabel(d.scope)} ${d.key}`,
        message: `${d.ttl ? `For ${span}` : 'Until you remove it'}. Shown on Bans & blocks.`,
      });
      void refreshDecisions();
    } catch (err) {
      notifications.show({ color: 'red', title: `${verb} failed`, message: err instanceof Error ? err.message : String(err) });
    }
  };

  const handleQuickBan = (key: string, ttl = '1h', scope: 'ip' | 'prefix' = 'ip') =>
    handleDecide({ scope, key, action: 'deny', ttl, reason: scope === 'prefix' ? 'console subnet quick-ban' : 'console quick-ban' });

  const openSite = useCallback((routeName: string) => {
    setSiteIntent({ action: 'open', name: routeName });
    setTab('sites');
  }, []);

  const addSiteForHost = useCallback((host: string, domain?: string) => {
    setSiteIntent({ action: 'add', host, domain });
    setTab('sites');
  }, []);

  const openSiteEvents = useCallback((routeName: string) => {
    setEventsRouteFilter(routeName);
    setTab('events');
  }, []);

  // A 1-click rule action: open the rule builder, filled in, on the profile the traffic's route really uses.
  // preferAgent: with no route, an agent route's profile (a caller on Traffic & agents); a crawler wants the site's.
  const openRuleBuilder = useCallback(
    (draft: RuleDraft, routeName?: string, preferAgent = !routeName) => {
      const profile = profileForRoute(draftCfg?.server?.proxy?.routes, routeName, preferAgent);
      setSelectedProfile(profile);
      setRuleSeed({ profile, draft });
      setTab('profiles');
    },
    [draftCfg],
  );

  const openProfile = useCallback((profileName: string) => {
    setSelectedProfile(profileName);
    setTab('profiles');
  }, []);

  const openExplainWith = useCallback((prefill: Partial<ExplainRequest>) => {
    setExplainPrefill(prefill);
    setTab('explain');
  }, []);

  const openCloudflareExport = useCallback(() => {
    setIntegrationsTab('cloudflare');
    setTab('integrations');
  }, []);

  const openHistorySettings = useCallback(() => {
    setIntegrationsTab('history');
    setTab('integrations');
  }, []);

  const routeNames = useMemo(
    () => (draftCfg?.server?.proxy?.routes ?? []).map((r) => r.name).filter(Boolean),
    [draftCfg],
  );
  const knownHosts = useMemo(() => {
    const hosts = new Set<string>();
    const add = (h?: string) => {
      const trimmed = (h ?? '').trim();
      if (trimmed && trimmed !== '*') hosts.add(trimmed);
    };
    for (const r of draftCfg?.server?.proxy?.routes ?? []) {
      for (const h of r.hosts ?? []) add(h);
    }
    for (const a of status?.route_activity ?? []) {
      for (const h of a.hosts ?? []) add(h);
    }
    for (const u of status?.unmatched?.hosts ?? []) add(u.host);
    return Array.from(hosts).sort((a, b) => a.localeCompare(b));
  }, [draftCfg, status]);
  // The menu shows how many domains there are, like the other menu numbers, and a warning sign when
  // some need attention. Same report and 7-day window as the Domains page, so the two agree.
  const [domainMenu, setDomainMenu] = useState<{ total: number; attention: number; names: string[] }>({ total: 0, attention: 0, names: [] });
  useEffect(() => {
    if (!liveCfg) return;
    const controller = new AbortController();
    const load = () => {
      const now = Date.now();
      api
        .getDomains({ since: new Date(now - 7 * 24 * 60 * 60 * 1000).toISOString(), until: new Date(now).toISOString() }, controller.signal)
        .then((report) => setDomainMenu({ total: domainCount(report), attention: attentionCount(report), names: protectedDomains(report) }))
        .catch(() => {
          // The badge is a hint: the Domains page reports load errors itself.
        });
    };
    load();
    const timer = window.setInterval(load, 60_000);
    return () => {
      controller.abort();
      window.clearInterval(timer);
    };
  }, [liveCfg]);
  // Plugin panels (Add-ons). With none, the menu has no Add-ons item and nothing else changes.
  const [plugins, setPlugins] = useState<PluginPanel[]>([]);
  const [pluginsLoaded, setPluginsLoaded] = useState(false);
  const refreshPlugins = useCallback(async () => {
    try {
      setPlugins(await api.getPlugins());
      setPluginsLoaded(true);
    } catch {
      // Kept as they were: the next poll tries again.
    }
  }, []);
  const replacePlugin = useCallback((p: PluginPanel) => setPlugins((list) => list.map((x) => (x.id === p.id ? p : x))), []);
  const throttlePanel = useMemo(
    () => plugins.find((p) => p.id === 'crawler_throttle' && p.writable && p.fields?.some((f) => f.key === 'rules' && f.kind === 'table')) ?? null,
    [plugins],
  );
  const openThrottleModal = canWrite && throttlePanel ? setThrottleTarget : undefined;
  useEffect(() => {
    if (!readyToLoad) return;
    void refreshPlugins();
    const timer = window.setInterval(() => void refreshPlugins(), tab === 'addons' ? 10_000 : 60_000);
    return () => window.clearInterval(timer);
  }, [readyToLoad, refreshPlugins, tab]);
  useEffect(() => {
    if (tab === 'addons' && pluginsLoaded && plugins.length === 0) setTab('overview');
  }, [tab, pluginsLoaded, plugins.length]);
  // The browser tab says which Aegis this is, so several open consoles can be told apart.
  useEffect(() => {
    document.title = `${instanceLabel(auth?.instance_name, domainMenu.names, window.location.host)} — Aegis`;
  }, [auth?.instance_name, domainMenu.names]);
  const catchAllRoutes = useMemo(() => {
    const names = new Set<string>();
    for (const r of draftCfg?.server?.proxy?.routes ?? []) {
      if (r.name && isCatchAllHosts(r.hosts)) names.add(r.name);
    }
    for (const a of status?.route_activity ?? []) {
      if (a.name && isCatchAllHosts(a.hosts)) names.add(a.name);
    }
    return Array.from(names);
  }, [draftCfg, status]);
  const profileNames = useMemo(
    () => Array.from(new Set(['default', ...Object.keys(draftCfg?.policies?.profiles ?? {})])),
    [draftCfg],
  );

  if (auth && auth.auth_required && !auth.authenticated) {
    return (
      <Center h="100vh" p="md">
        <Paper withBorder shadow="md" p="xl" radius="md" w={380}>
          <form onSubmit={handleLogin}>
            <Stack gap="md">
              <Group gap="xs">
                <AegisMark size={32} />
                <Title order={3}>Aegis Console</Title>
              </Group>
              <Stack gap={4}>
                <Text size="xs" c="dimmed">You are signing in to:</Text>
                <InstanceLabel name={auth.instance_name} env={auth.instance_env} host={window.location.host} />
              </Stack>
              <Text size="sm" c="dimmed">
                Sign in to manage routes, rules, live events, and bans.
              </Text>
              {loginErr && (
                <Alert color="red" variant="light">
                  {loginErr}
                </Alert>
              )}
              {auth.methods?.password !== false && (
                <>
                  {auth.methods?.username_required && (
                    <TextInput
                      label="Username"
                      placeholder="Enter username"
                      value={loginUsername}
                      onChange={(e) => setLoginUsername(e.currentTarget.value)}
                      required
                      autoFocus
                    />
                  )}
                  <PasswordInput
                    label="Password"
                    placeholder="Enter password"
                    leftSection={<IconLock size={16} />}
                    value={loginPassword}
                    onChange={(e) => setLoginPassword(e.currentTarget.value)}
                    required
                    autoFocus={!auth.methods?.username_required}
                  />
                  <Button type="submit" loading={loginBusy} fullWidth>
                    Sign in
                  </Button>
                </>
              )}
              {auth.methods?.password !== false && (auth.methods?.passkey || auth.methods?.oidc) && (
                <Divider label="or" labelPosition="center" />
              )}
              {auth.methods?.passkey && (
                <>
                  <Button
                    type="button"
                    variant="light"
                    leftSection={<IconKey size={16} />}
                    loading={passkeyBusy}
                    disabled={!passkeySupported() || loginBusy}
                    onClick={() => void handlePasskeyLogin()}
                    fullWidth
                  >
                    Sign in with passkey
                  </Button>
                  {!passkeySupported() && (
                    <Text size="xs" c="dimmed" ta="center">
                      Passkeys require HTTPS (or localhost) in a supported browser.
                    </Text>
                  )}
                </>
              )}
              {auth.methods?.oidc && (
                <Button component="a" href="/auth/oidc/login" variant="light" fullWidth>
                  Sign in with {auth.methods.oidc_label || 'SSO'}
                </Button>
              )}
            </Stack>
          </form>
        </Paper>
      </Center>
    );
  }

  const monitorNav: { key: TabKey; label: string; icon: React.ReactNode; badge?: number; badgeColor?: string }[] = [
    { key: 'overview', label: 'Overview', icon: <IconDashboard size={18} /> },
    { key: 'events', label: 'Events', icon: <IconActivity size={18} />, badge: events.length },
    { key: 'decisions', label: 'Bans & blocks', icon: <IconBan size={18} />, badge: decisions.length, badgeColor: 'red' },
    { key: 'agents', label: 'Traffic & agents', icon: <IconRobot size={18} /> },
    { key: 'explain', label: 'Test request', icon: <IconBug size={18} /> },
  ];

  const sitesNav: { key: TabKey; label: string; icon: React.ReactNode; badge?: number; warning?: string }[] = [
    { key: 'sites', label: 'Routes', icon: <IconRoute size={18} />, badge: routeNames.length },
    {
      key: 'domains',
      label: 'Domains',
      icon: <IconWorld size={18} />,
      badge: domainMenu.total,
        warning:
          domainMenu.attention === 0
            ? undefined
            : domainMenu.attention === 1
              ? '1 domain has no route yet'
              : `${domainMenu.attention} domains have no route yet`,
    },
    { key: 'profiles', label: 'Profiles & rules', icon: <IconGavel size={18} /> },
  ];

  const nodeNav: { key: TabKey; label: string; icon: React.ReactNode }[] = [
    { key: 'protection', label: 'Protection', icon: <IconShieldCog size={18} /> },
    { key: 'proxy', label: 'Proxy & identity', icon: <IconNetwork size={18} /> },
    { key: 'integrations', label: 'Integrations', icon: <IconPlugConnected size={18} /> },
    ...(plugins.length > 0 ? [{ key: 'addons' as TabKey, label: 'Add-ons', icon: <IconPuzzle size={18} /> }] : []),
    { key: 'yaml', label: 'Raw YAML', icon: <IconCode size={18} /> },
  ];

  const renderNav = (
    items: { key: TabKey; label: string; icon: React.ReactNode; badge?: number; badgeColor?: string; warning?: string }[],
  ) =>
    items.map((item) => (
      <NavLink
        key={item.key}
        active={tab === item.key}
        label={item.label}
        leftSection={item.icon}
        rightSection={
          item.badge !== undefined && item.badge > 0 ? (
            <Group gap={6} wrap="nowrap">
              {item.warning && (
                <Tooltip label={item.warning} withArrow>
                  <span role="img" aria-label={item.warning} className="aegis-nav-warning">
                    <IconAlertTriangle size={15} />
                  </span>
                </Tooltip>
              )}
              <Badge size="xs" variant="light" color={item.badgeColor ?? 'gray'}>
                {item.badge}
              </Badge>
            </Group>
          ) : undefined
        }
        onClick={() => {
          setTab(item.key);
          close();
        }}
        className="aegis-nav-link"
      />
    ));

  return (
    <AppShell
      header={{ height: 52 }}
      navbar={{ width: 236, breakpoint: 'sm', collapsed: { mobile: !opened } }}
      padding="md"
    >
      <AppShell.Header className="aegis-shell-surface">
        <Group h="100%" px="md" justify="space-between">
          <Group gap="sm">
            <Burger opened={opened} onClick={toggle} hiddenFrom="sm" size="sm" />
            <AegisMark size={24} />
            <Title order={5} visibleFrom="md" className="aegis-brand-title">Aegis Console</Title>
            <InstanceLabel name={auth?.instance_name} env={auth?.instance_env} domains={domainMenu.names} host={window.location.host} />
            {status && (
              <>
                <Badge color={status.ready ? 'teal' : 'red'} variant="dot" size="sm">
                  {status.ready ? 'Ready' : 'Draining'}
                </Badge>
                <Badge variant="default" size="sm">
                  {status.enforcement === 'shadow' ? 'Watch only' : 'Enforce'}
                </Badge>
                <Badge variant="default" size="sm" visibleFrom="sm">
                  {status.mode}
                </Badge>
              </>
            )}
          </Group>
          <Group gap="xs">
            {isDirty && (
              <Tooltip label="You have unapplied config changes. Open any settings page to save or discard." withArrow>
                <Badge color="yellow" variant="light" size="sm" visibleFrom="sm">
                  Unsaved draft
                </Badge>
              </Tooltip>
            )}
            <Badge color={sseState === 'live' ? 'teal' : sseState === 'disconnected' ? 'red' : 'gray'} variant="light" size="xs" visibleFrom="xs">
              {sseState === 'paused' ? 'Paused' : sseState === 'live' ? 'Live' : sseState === 'disconnected' ? 'Disconnected' : 'Reconnecting'}
            </Badge>
            <ThemePicker themeId={themeId} onThemeChange={onThemeChange} />
            {auth?.auth_required && auth.authenticated && (
              <>
                {auth.role === 'read-only' && (
                  <Tooltip label="Signed in with read-only permissions; changes are disabled." withArrow>
                    <Badge color="yellow" variant="light" size="sm">
                      Read-only
                    </Badge>
                  </Tooltip>
                )}
                {auth.methods?.passkey && (auth.via === 'password' || auth.via === 'passkey') && (
                  <Tooltip label="Manage passkeys" withArrow>
                    <ActionIcon variant="default" size="lg" onClick={openPasskeys} aria-label="Manage passkeys">
                      <IconKey size={18} />
                    </ActionIcon>
                  </Tooltip>
                )}
                <Tooltip label={`Sign out (${auth.user || 'operator'})`} withArrow>
                  <ActionIcon variant="default" size="lg" onClick={handleLogout} aria-label="Sign out">
                    <IconLogout size={18} />
                  </ActionIcon>
                </Tooltip>
              </>
            )}
          </Group>
        </Group>
      </AppShell.Header>

      <AppShell.Navbar p="xs" className="aegis-shell-surface">
        <AppShell.Section grow component={ScrollArea}>
          <Stack gap={4}>
            <Box px="xs" py={4} className="aegis-eyebrow">
              Monitor
            </Box>
            {renderNav(monitorNav)}

            <Divider my="xs" />

            <Box px="xs" py={4} className="aegis-eyebrow">
              Domains &amp; routes
            </Box>
            {renderNav(sitesNav)}

            <Divider my="xs" />

            <Box px="xs" py={4} className="aegis-eyebrow">
              Node
            </Box>
            {renderNav(nodeNav)}
          </Stack>
        </AppShell.Section>
        {status?.version && (
          <AppShell.Section pt="xs" className="aegis-shell-footer">
            <Group justify="space-between" px="xs" py={2}>
              <Text size="xs" c="dimmed">
                Aegis
              </Text>
              <Tooltip label={status.commit ? `Commit ${status.commit}` : status.version} withArrow>
                <Text size="xs" ff="monospace" c="dimmed" data-testid="app-version">
                  {status.version}
                </Text>
              </Tooltip>
            </Group>
          </AppShell.Section>
        )}
      </AppShell.Navbar>

      <AppShell.Main>
        <Box className={['overview', 'events', 'decisions', 'agents', 'domains', 'sites'].includes(tab) ? 'aegis-page-fluid' : 'aegis-page-wide'}>
          {connError && (
            <Alert color="red" mb="md" title="Control API connection issue">
              {connError}
            </Alert>
          )}
          {tab === 'overview' && (
            <OverviewPage
              status={status}
              caps={caps}
              config={liveCfg}
              decisions={decisions}
              events={events}
              routes={draftCfg?.server?.proxy?.routes}
              onNavigate={(t) => setTab(t)}
              onOpenProtectionTab={(sub) => {
                setProtectionTab(sub);
                setTab('protection');
              }}
              onFilterEvents={(preset) => {
                setEventsRouteFilter('all');
                setEventsPreset(typeof preset === 'string' ? { query: preset } : preset);
                setTab('events');
              }}
              onOpenSite={openSite}
              onAddSiteForHost={addSiteForHost}
            />
          )}
          {tab === 'events' && (
            <EventsPage
              events={events}
              routeNames={routeNames}
              knownHosts={knownHosts}
              catchAllRoutes={catchAllRoutes}
              historyConfig={liveCfg?.events?.history}
              routeFilter={eventsRouteFilter}
              onRouteFilterChange={setEventsRouteFilter}
              initialPreset={eventsPreset}
              onConsumeInitialPreset={() => setEventsPreset(null)}
              paused={paused}
              onTogglePause={() => setPaused((p) => !p)}
              onClear={() => setEvents([])}
              canWrite={canWrite}
              onQuickBan={handleQuickBan}
              onDecide={handleDecide}
              onRuleAction={openRuleBuilder}
              onThrottle={openThrottleModal}
              onTestRequest={openExplainWith}
              onOpenSite={openSite}
              onAddSiteForHost={addSiteForHost}
              onOpenHistorySettings={openHistorySettings}
            />
          )}
          {tab === 'decisions' && (
            <DecisionsPage
              decisions={decisions}
              writable={canWrite}
              scopes={caps?.scopes ?? ['ip', 'prefix', 'asn', 'ja4']}
              onRefresh={refreshDecisions}
              onExportCloudflare={openCloudflareExport}
            />
          )}
          {tab === 'explain' && (
            <ExplainPage
              routeNames={routeNames}
              profileNames={profileNames}
              prefill={explainPrefill}
              onConsumePrefill={() => setExplainPrefill(null)}
            />
          )}
          {tab === 'sites' && (
            <SitesPage
              draft={draftCfg}
              status={status}
              events={events}
              dirty={isDirty}
              canApply={canApply}
              isAdmin={isAdmin}
              saving={savingCfg}
              intent={siteIntent}
              onConsumeIntent={() => setSiteIntent(null)}
              onChange={updateDraft}
              onSave={() => void handleSaveDraft()}
              onValidate={() => void handleValidateDraft()}
              onDiscard={discardDraft}
              onOpenEvents={openSiteEvents}
              onOpenProfile={openProfile}
            />
          )}
          {tab === 'agents' && (
            <AgentsPage
              isAdmin={isAdmin}
              draft={draftCfg}
              onChange={updateDraft}
              onOpenSites={() => setTab('sites')}
              canWrite={canWrite}
              onDecide={handleDecide}
              onRuleAction={openRuleBuilder}
              onThrottle={openThrottleModal}
              onOpenBotSignatures={() => {
                setProtectionTab('bots');
                setTab('protection');
              }}
            />
          )}
          {tab === 'domains' && (
            <DomainsPage
              isAdmin={isAdmin}
              onOpenSite={openSite}
              onAddSiteForHost={addSiteForHost}
              onOpenSiteEvents={openSiteEvents}
            />
          )}
          {tab === 'profiles' && (
            <PoliciesPage
              draft={draftCfg}
              dirty={isDirty}
              canApply={canApply}
              isAdmin={isAdmin}
              saving={savingCfg}
              selectedProfile={selectedProfile}
              onSelectProfile={setSelectedProfile}
              onChange={updateDraft}
              onSave={() => void handleSaveDraft()}
              onValidate={() => void handleValidateDraft()}
              onDiscard={discardDraft}
              onOpenSite={openSite}
              ruleSeed={ruleSeed}
              onConsumeRuleSeed={() => setRuleSeed(null)}
            />
          )}
          {tab === 'protection' && (
            <ProtectionPage
              draft={draftCfg}
              dirty={isDirty}
              canApply={canApply}
              isAdmin={isAdmin}
              saving={savingCfg}
              activeTab={protectionTab}
              onTabChange={setProtectionTab}
              onChange={updateDraft}
              onSave={() => void handleSaveDraft()}
              onValidate={() => void handleValidateDraft()}
              onDiscard={discardDraft}
              onBlockBot={
                canApply
                  ? (ua) => openRuleBuilder({ conditions: [{ type: 'ua', value: ua }], keepCrawlers: false, outcome: 'block', mode: '' }, undefined, false)
                  : undefined
              }
              onThrottleBot={openThrottleModal}
            />
          )}
          {tab === 'proxy' && (
            <ProxyIdentityPage
              draft={draftCfg}
              dirty={isDirty}
              canApply={canApply}
              isAdmin={isAdmin}
              saving={savingCfg}
              onChange={updateDraft}
              onSave={() => void handleSaveDraft()}
              onValidate={() => void handleValidateDraft()}
              onDiscard={discardDraft}
            />
          )}
          {tab === 'integrations' && (
            <IntegrationsPage
              draft={draftCfg}
              live={liveCfg}
              status={status}
              dirty={isDirty}
              canApply={canApply}
              canManageSecrets={Boolean(caps?.managed_secrets)}
              isAdmin={isAdmin}
              saving={savingCfg}
              activeTab={integrationsTab}
              onTabChange={setIntegrationsTab}
              onChange={updateDraft}
              onSave={() => void handleSaveDraft()}
              onValidate={() => void handleValidateDraft()}
              onDiscard={discardDraft}
              onReloadConfig={reloadConfig}
              onEventsPruned={() => {
                void api
                  .getEvents(200)
                  .then((evs) => setEvents((evs.events ?? []).slice().reverse().map((e) => ({ ...e, _seq: seqRef.current++ }))))
                  .catch(() => {});
              }}
            />
          )}
          {tab === 'addons' && plugins.length > 0 && (
            <PluginsPage
              plugins={plugins}
              canWrite={canWrite}
              readOnlyNote={isAdmin ? 'Changes from the Console are off: set server.admin.writable: true in aegis.yaml.' : 'Your signed-in role is read-only.'}
              onRefresh={refreshPlugins}
              onReplace={replacePlugin}
              onFilterEvents={(preset) => {
                setEventsRouteFilter('all');
                setEventsPreset(preset);
                setTab('events');
              }}
            />
          )}
          {tab === 'yaml' && (
            <ConfigPage
              cfg={liveCfg}
              hasFormDraftChanges={isDirty}
              configWritable={canApply}
              canValidate={isAdmin}
              onReload={reloadConfig}
            />
          )}
        </Box>
      </AppShell.Main>
      <PasskeysModal opened={passkeysOpen} onClose={closePasskeys} />
      <ThrottleCrawlerModal
        target={throttleTarget}
        panel={throttlePanel}
        onClose={() => setThrottleTarget(null)}
        onSaved={replacePlugin}
      />
    </AppShell>
  );
}
