import { useCallback, useEffect, useRef, useState } from 'react';
import {
  ActionIcon,
  Alert,
  AppShell,
  Badge,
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
  Title,
  Tooltip,
  useComputedColorScheme,
  useMantineColorScheme,
} from '@mantine/core';
import { useDisclosure } from '@mantine/hooks';
import { notifications } from '@mantine/notifications';
import {
  IconActivity,
  IconBan,
  IconBug,
  IconCode,
  IconDashboard,
  IconFlame,
  IconGavel,
  IconKey,
  IconLock,
  IconLogout,
  IconMoon,
  IconPlugConnected,
  IconRadar2,
  IconRoute,
  IconShieldCheck,
  IconShieldCog,
  IconSun,
} from '@tabler/icons-react';
import { api, APIError, AegisEvent, AuthState, CANONICAL_EVENT_KINDS, Capabilities, NodeStatus, StoredDecision } from './api/client';
import { AegisConfig, configToYAML } from './api/configTypes';
import { OverviewPage } from './pages/OverviewPage';
import { EventsPage } from './pages/EventsPage';
import { DecisionsPage } from './pages/DecisionsPage';
import { ExplainPage } from './pages/ExplainPage';
import { ChallengesPage } from './pages/ChallengesPage';
import { PoliciesPage } from './pages/PoliciesPage';
import { FeedsPage } from './pages/FeedsPage';
import { BehaviorPage } from './pages/BehaviorPage';
import { IntegrationsPage } from './pages/IntegrationsPage';
import { RoutesPage } from './pages/RoutesPage';
import { WebBotAuthPage } from './pages/WebBotAuthPage';
import { ConfigPage } from './pages/ConfigPage';

type TabKey =
  | 'overview'
  | 'events'
  | 'decisions'
  | 'challenges'
  | 'policies'
  | 'feeds'
  | 'behavior'
  | 'routes'
  | 'webbotauth'
  | 'integrations'
  | 'explain'
  | 'yaml';

const MAX_EVENTS = 500;

export function App() {
  const [opened, { toggle, close }] = useDisclosure();
  const [tab, setTab] = useState<TabKey>('overview');
  const [auth, setAuth] = useState<AuthState | null>(null);
  const [loginPassword, setLoginPassword] = useState('');
  const [loginErr, setLoginErr] = useState<string | null>(null);
  const [loginBusy, setLoginBusy] = useState(false);

  const [status, setStatus] = useState<NodeStatus | null>(null);
  const [caps, setCaps] = useState<Capabilities | null>(null);
  const [liveCfg, setLiveCfg] = useState<AegisConfig | null>(null);
  const [savingCfg, setSavingCfg] = useState(false);
  const [decisions, setDecisions] = useState<StoredDecision[]>([]);
  const [events, setEvents] = useState<AegisEvent[]>([]);
  const [paused, setPaused] = useState(false);
  const [sseState, setSseState] = useState<'live' | 'reconnecting' | 'disconnected' | 'paused'>('reconnecting');
  const [connError, setConnError] = useState<string | null>(null);
  const seqRef = useRef(1);

  const { setColorScheme } = useMantineColorScheme();
  const computedScheme = useComputedColorScheme('dark', { getInitialValueInEffect: true });

  const reloadConfig = useCallback(async () => {
    try {
      const [st, cfg] = await Promise.all([api.getStatus(), api.getConfig()]);
      setStatus(st);
      setLiveCfg(cfg as unknown as AegisConfig);
    } catch (err) {
      notifications.show({
        color: 'yellow',
        title: 'Refresh Warning',
        message: err instanceof Error ? err.message : 'Unable to refresh live configuration.',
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
      setStatus(st);
      setCaps(cp);
      setDecisions(decs.decisions ?? []);
      setEvents((evs.events ?? []).slice().reverse().map((e) => ({ ...e, _seq: seqRef.current++ })));
      setLiveCfg(cfg as unknown as AegisConfig);
      setConnError(null);
    } catch (err) {
      if (err instanceof APIError && err.status === 401) {
        setAuth({ auth_required: true, authenticated: false });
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

  const handleValidateCfg = async (next: AegisConfig) => {
    setSavingCfg(true);
    try {
      const res = await api.validateConfig(configToYAML(next));
      notifications.show({
        color: res.valid ? 'teal' : 'red',
        title: res.valid ? 'Configuration Valid' : 'Validation Failed',
        message: res.error || (res.warnings?.length ? res.warnings.join(' · ') : 'Ready to apply cleanly.'),
      });
    } catch (err) {
      notifications.show({ color: 'red', title: 'Validation Failed', message: err instanceof Error ? err.message : String(err) });
    } finally {
      setSavingCfg(false);
    }
  };

  const handleSaveCfg = async (next: AegisConfig) => {
    setSavingCfg(true);
    try {
      const res = await api.applyConfig(configToYAML(next));
      notifications.show({
        color: 'teal',
        title: 'Settings Applied Live',
        message: res.warnings?.length ? `Applied with warnings: ${res.warnings.join(' · ')}` : 'Aegis reloaded atomically.',
      });
      await reloadConfig();
    } catch (err) {
      notifications.show({ color: 'red', title: 'Apply Failed', message: err instanceof Error ? err.message : String(err) });
    } finally {
      setSavingCfg(false);
    }
  };

  useEffect(() => {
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
            setAuth({ auth_required: true, authenticated: false });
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
      const res = await api.login(loginPassword);
      setAuth(res);
      setLoginPassword('');
    } catch (err) {
      setLoginErr(err instanceof Error ? err.message : 'Invalid password');
    } finally {
      setLoginBusy(false);
    }
  };

  const handleLogout = async () => {
    await api.logout().catch(() => {});
    setAuth({ auth_required: true, authenticated: false });
  };

  const handleQuickBan = async (ip: string) => {
    if (!caps?.writable) {
      notifications.show({ color: 'yellow', title: 'Read-only mode', message: 'Enable server.admin.writable to manage bans.' });
      return;
    }
    try {
      await api.addDecision({ scope: 'ip', key: ip, action: 'deny', ttl: '1h', reason: 'console quick-ban' });
      notifications.show({ color: 'red', title: 'IP Banned', message: `Blocked ${ip} for 1h` });
      void refreshDecisions();
    } catch (err) {
      notifications.show({ color: 'red', title: 'Ban failed', message: err instanceof Error ? err.message : String(err) });
    }
  };

  if (auth && auth.auth_required && !auth.authenticated) {
    return (
      <Center h="100vh" p="md">
        <Paper withBorder shadow="md" p="xl" radius="md" w={380}>
          <form onSubmit={handleLogin}>
            <Stack gap="md">
              <Group gap="xs">
                <IconShieldCheck size={28} color="var(--mantine-color-indigo-5)" />
                <Title order={3}>Aegis Console</Title>
              </Group>
              <Text size="sm" c="dimmed">
                Sign in to manage edge policies, challenges, live events, and active bans.
              </Text>
              {loginErr && <Alert color="red" variant="light">{loginErr}</Alert>}
              <PasswordInput
                label="Operator Password"
                placeholder="Enter password"
                leftSection={<IconLock size={16} />}
                value={loginPassword}
                onChange={(e) => setLoginPassword(e.currentTarget.value)}
                required
                autoFocus
              />
              <Button type="submit" loading={loginBusy} fullWidth>Sign In</Button>
            </Stack>
          </form>
        </Paper>
      </Center>
    );
  }

  const monitorNav: { key: TabKey; label: string; icon: React.ReactNode; badge?: number }[] = [
    { key: 'overview', label: 'Overview', icon: <IconDashboard size={18} /> },
    { key: 'events', label: 'Live Events', icon: <IconActivity size={18} />, badge: events.length },
    { key: 'decisions', label: 'Bans & Blocks', icon: <IconBan size={18} />, badge: decisions.length },
    { key: 'explain', label: 'Explain Debugger', icon: <IconBug size={18} /> },
  ];

  const settingsNav: { key: TabKey; label: string; icon: React.ReactNode }[] = [
    { key: 'challenges', label: 'Challenges & Scoring', icon: <IconShieldCog size={18} /> },
    { key: 'policies', label: 'Rules, Endpoints & UAs', icon: <IconGavel size={18} /> },
    { key: 'feeds', label: 'Feeds & Crawlers', icon: <IconRadar2 size={18} /> },
    { key: 'behavior', label: 'Behavioral Defenses', icon: <IconFlame size={18} /> },
    { key: 'routes', label: 'Routes & Identity', icon: <IconRoute size={18} /> },
    { key: 'webbotauth', label: 'Web Bot Auth', icon: <IconKey size={18} /> },
    { key: 'integrations', label: 'CrowdSec & Cloudflare', icon: <IconPlugConnected size={18} /> },
    { key: 'yaml', label: 'Raw YAML', icon: <IconCode size={18} /> },
  ];

  const renderNav = (items: { key: TabKey; label: string; icon: React.ReactNode; badge?: number }[]) =>
    items.map((item) => (
      <NavLink
        key={item.key}
        active={tab === item.key}
        label={item.label}
        leftSection={item.icon}
        rightSection={
          item.badge !== undefined && item.badge > 0 ? (
            <Badge size="xs" variant="light" color={item.key === 'decisions' ? 'red' : 'indigo'}>
              {item.badge}
            </Badge>
          ) : undefined
        }
        onClick={() => {
          setTab(item.key);
          close();
        }}
        style={{ borderRadius: 'var(--mantine-radius-md)' }}
      />
    ));

  return (
    <AppShell
      header={{ height: 58 }}
      navbar={{ width: 250, breakpoint: 'sm', collapsed: { mobile: !opened } }}
      padding="md"
    >
      <AppShell.Header>
        <Group h="100%" px="md" justify="space-between">
          <Group gap="sm">
            <Burger opened={opened} onClick={toggle} hiddenFrom="sm" size="sm" />
            <IconShieldCheck size={24} color="var(--mantine-color-indigo-5)" />
            <Title order={4}>Aegis Console</Title>
            {status && (
              <>
                <Badge color={status.ready ? 'teal' : 'red'} variant="dot" size="sm">
                  {status.ready ? 'Ready' : 'Draining'}
                </Badge>
                <Badge color={status.enforcement === 'enforce' ? 'indigo' : 'yellow'} variant="light" size="sm">
                  {status.enforcement}
                </Badge>
                <Badge color="gray" variant="outline" size="sm" visibleFrom="sm">
                  {status.mode}
                </Badge>
              </>
            )}
          </Group>
          <Group gap="xs">
            <Badge color={sseState === 'live' ? 'teal' : sseState === 'disconnected' ? 'red' : 'gray'} variant="light" size="xs" visibleFrom="xs">
              {sseState === 'paused' ? 'Stream Paused' : sseState === 'live' ? 'SSE Live' : sseState === 'disconnected' ? 'Disconnected' : 'Reconnecting'}
            </Badge>
            <Tooltip label={`Switch to ${computedScheme === 'dark' ? 'light' : 'dark'} mode`}>
              <ActionIcon
                variant="default"
                size="lg"
                onClick={() => setColorScheme(computedScheme === 'dark' ? 'light' : 'dark')}
                aria-label="Toggle color scheme"
              >
                {computedScheme === 'dark' ? <IconSun size={18} /> : <IconMoon size={18} />}
              </ActionIcon>
            </Tooltip>
            {auth?.auth_required && (
              <Tooltip label="Sign out">
                <ActionIcon variant="default" size="lg" onClick={handleLogout} aria-label="Sign out">
                  <IconLogout size={18} />
                </ActionIcon>
              </Tooltip>
            )}
          </Group>
        </Group>
      </AppShell.Header>

      <AppShell.Navbar p="xs">
        <AppShell.Section grow component={ScrollArea}>
          <Stack gap={4}>
            <Text size="xs" fw={700} tt="uppercase" c="dimmed" px="xs" py={4}>
              Monitor &amp; Respond
            </Text>
            {renderNav(monitorNav)}
            <Divider my="xs" />
            <Text size="xs" fw={700} tt="uppercase" c="dimmed" px="xs" py={4}>
              Protection Settings
            </Text>
            {renderNav(settingsNav)}
          </Stack>
        </AppShell.Section>
      </AppShell.Navbar>

      <AppShell.Main>
        {connError && (
          <Alert color="red" mb="md" title="Control API connection issue">
            {connError}
          </Alert>
        )}
        {tab === 'overview' && (
          <OverviewPage
            status={status}
            caps={caps}
            decisions={decisions}
            events={events}
            onNavigate={(t) => setTab(t === 'config' ? 'challenges' : t)}
          />
        )}
        {tab === 'events' && (
          <EventsPage
            events={events}
            paused={paused}
            onTogglePause={() => setPaused((p) => !p)}
            onClear={() => setEvents([])}
            canWrite={Boolean(caps?.writable)}
            onQuickBan={handleQuickBan}
          />
        )}
        {tab === 'decisions' && (
          <DecisionsPage
            decisions={decisions}
            writable={Boolean(caps?.writable)}
            scopes={caps?.scopes ?? ['ip', 'prefix', 'asn', 'ja4']}
            onRefresh={refreshDecisions}
          />
        )}
        {tab === 'challenges' && (
          <ChallengesPage
            cfg={liveCfg}
            canApply={Boolean(caps?.config_writable)}
            saving={savingCfg}
            onSave={handleSaveCfg}
            onValidate={handleValidateCfg}
          />
        )}
        {tab === 'policies' && (
          <PoliciesPage
            cfg={liveCfg}
            canApply={Boolean(caps?.config_writable)}
            saving={savingCfg}
            onSave={handleSaveCfg}
            onValidate={handleValidateCfg}
          />
        )}
        {tab === 'feeds' && (
          <FeedsPage
            cfg={liveCfg}
            canApply={Boolean(caps?.config_writable)}
            saving={savingCfg}
            onSave={handleSaveCfg}
            onValidate={handleValidateCfg}
          />
        )}
        {tab === 'behavior' && (
          <BehaviorPage
            cfg={liveCfg}
            canApply={Boolean(caps?.config_writable)}
            saving={savingCfg}
            onSave={handleSaveCfg}
            onValidate={handleValidateCfg}
          />
        )}
        {tab === 'routes' && (
          <RoutesPage
            cfg={liveCfg}
            canApply={Boolean(caps?.config_writable)}
            saving={savingCfg}
            onSave={handleSaveCfg}
            onValidate={handleValidateCfg}
          />
        )}
        {tab === 'webbotauth' && (
          <WebBotAuthPage
            cfg={liveCfg}
            canApply={Boolean(caps?.config_writable)}
            saving={savingCfg}
            onSave={handleSaveCfg}
            onValidate={handleValidateCfg}
          />
        )}
        {tab === 'integrations' && (
          <IntegrationsPage
            cfg={liveCfg}
            canApply={Boolean(caps?.config_writable)}
            saving={savingCfg}
            onSave={handleSaveCfg}
            onValidate={handleValidateCfg}
          />
        )}
        {tab === 'explain' && <ExplainPage />}
        {tab === 'yaml' && (
          <ConfigPage
            cfg={liveCfg}
            configWritable={Boolean(caps?.config_writable)}
            onReload={reloadConfig}
          />
        )}
      </AppShell.Main>
    </AppShell>
  );
}
