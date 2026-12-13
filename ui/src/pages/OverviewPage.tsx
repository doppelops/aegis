import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ActionIcon,
  Alert,
  Badge,
  Box,
  Button,
  Card,
  Code,
  Grid,
  Group,
  Loader,
  Paper,
  Progress,
  SegmentedControl,
  SimpleGrid,
  Stack,
  Switch,
  Table,
  Text,
  Tooltip,
  UnstyledButton,
} from '@mantine/core';
import {
  IconArrowRight,
  IconBug,
  IconCloudComputing,
  IconCpu,
  IconFlame,
  IconNetwork,
  IconPlus,
  IconRefresh,
  IconRobot,
  IconRouter,
  IconSettings,
  IconShieldCheck,
  IconShieldLock,
  IconWorld,
} from '@tabler/icons-react';
import {
  APIError,
  AegisEvent,
  Capabilities,
  NodeStatus,
  ProtectionSummary,
  StoredDecision,
  actionColor,
  api,
  eventKindColor,
  formatAge,
  formatUptime,
} from '../api/client';
import { AegisConfig, RouteConfig } from '../api/configTypes';
import { CatchAllNotice } from '../components/CatchAllNotice';
import { PageHeader } from '../components/PageHeader';
import { MethodsBreakdown, ProtectionTimelineChart, TopCountriesChart } from '../components/ProtectionCharts';
import { catchAllTrafficHits, isCatchAllHosts } from '../utils/catchAll';
import { buildFallbackSummary } from '../utils/summaryFallback';
import type { EventsPreset } from './EventsPage';
import type { ProtectionTab } from './ProtectionPage';
import { plainHostname } from '../utils/input';

type WindowPreset = '1h' | '6h' | '24h' | '7d';

const WINDOW_MS: Record<WindowPreset, number> = {
  '1h': 3600_000,
  '6h': 6 * 3600_000,
  '24h': 24 * 3600_000,
  '7d': 7 * 24 * 3600_000,
};

interface Props {
  status: NodeStatus | null;
  caps: Capabilities | null;
  config?: AegisConfig | null;
  decisions: StoredDecision[];
  events: AegisEvent[];
  routes?: RouteConfig[];
  onNavigate: (tab: 'events' | 'decisions' | 'explain' | 'sites' | 'protection' | 'proxy') => void;
  onOpenProtectionTab?: (sub: ProtectionTab) => void;
  onFilterEvents?: (preset: string | EventsPreset) => void;
  onOpenSite: (routeName: string) => void;
  onAddSiteForHost: (host: string) => void;
}

interface ShieldState {
  id: string;
  label: string;
  state: string;
  color: string;
  tip: string;
  icon: React.ReactNode;
  onClick: () => void;
}

export function OverviewPage({
  status,
  caps,
  config,
  decisions,
  events,
  routes,
  onNavigate,
  onOpenProtectionTab,
  onFilterEvents,
  onOpenSite,
  onAddSiteForHost,
}: Props) {
  const [windowPreset, setWindowPreset] = useState<WindowPreset>('24h');
  const [showRouterSeries, setShowRouterSeries] = useState(false);
  const [summary, setSummary] = useState<ProtectionSummary | null>(null);
  const [summaryWindow, setSummaryWindow] = useState<WindowPreset | null>(null);
  const [summaryLoading, setSummaryLoading] = useState(false);
  const [summaryError, setSummaryError] = useState<string | null>(null);
  const [usingFallback, setUsingFallback] = useState(false);
  const [tick, setTick] = useState(0);

  const loadSummary = useCallback(
    async (signal: AbortSignal) => {
      const now = new Date();
      const since = new Date(now.getTime() - WINDOW_MS[windowPreset]).toISOString();
      const until = now.toISOString();
      setSummaryLoading(true);
      try {
        const res = await api.getEventSummary({ since, until }, signal);
        if (signal.aborted) return;
        setSummary(res);
        setSummaryWindow(windowPreset);
        setSummaryError(null);
        setUsingFallback(false);
      } catch (err) {
        if (signal.aborted || (err instanceof DOMException && err.name === 'AbortError')) return;
        if (err instanceof APIError && err.status === 404) {
          setSummary(null);
          setSummaryWindow(null);
          setSummaryError(null);
          setUsingFallback(true);
        } else {
          setSummaryError(err instanceof Error ? err.message : 'Unable to refresh protection summary');
        }
      } finally {
        if (!signal.aborted) setSummaryLoading(false);
      }
    },
    [windowPreset],
  );

  useEffect(() => {
    let controller = new AbortController();
    let lastFetchAt = Date.now();
    const run = () => {
      controller.abort();
      controller = new AbortController();
      lastFetchAt = Date.now();
      void loadSummary(controller.signal);
    };
    void loadSummary(controller.signal);
    const id = window.setInterval(() => {
      if (document.hidden) return;
      run();
    }, 60_000);
    const onVisible = () => {
      if (!document.hidden && Date.now() - lastFetchAt >= 15_000) {
        run();
      }
    };
    document.addEventListener('visibilitychange', onVisible);
    return () => {
      controller.abort();
      window.clearInterval(id);
      document.removeEventListener('visibilitychange', onVisible);
    };
  }, [loadSummary, tick]);

  const effectiveSummary = useMemo<ProtectionSummary>(() => {
    if (summary && !usingFallback) return summary;
    const now = new Date();
    return buildFallbackSummary(events, new Date(now.getTime() - WINDOW_MS[windowPreset]).toISOString(), now.toISOString());
  }, [summary, usingFallback, events, windowPreset]);

  const shields = useMemo<ShieldState[]>(() => {
    const openProt = (sub: ProtectionTab) => () => {
      if (onOpenProtectionTab) onOpenProtectionTab(sub);
      else onNavigate('protection');
    };
    const enforceGlobal = (status?.enforcement ?? config?.server?.enforcement) !== 'shadow';
    const powKind = config?.challenge?.default_kind ?? 'pow-sha256';
    const powLabel = powKind === 'pow-argon2id' ? 'Argon2id WASM' : powKind === 'metarefresh' ? 'Meta-refresh' : 'SHA-256 PoW';

    const autoMode = config?.challenge?.automation?.mode ?? 'off';
    const interMode = config?.challenge?.interaction?.mode ?? 'off';
    const asks = config?.challenge?.step_up?.first === 'code' ? 'Asks for a code' : 'Asks to hold';
    const wafEnabled = Boolean(config?.waf?.enabled);
    const wafMode = config?.waf?.mode === 'enforce' ? 'enforce' : 'observe';
    const trapsOn = Boolean(config?.traps?.enabled);
    const trapsAction = config?.traps?.action === 'deny' ? 'Blocking' : 'Auto-banning';
    const feeds = config?.feeds ?? [];
    const blockFeeds = feeds.filter((f) => f.kind === 'blocklist' || f.kind === 'challengelist' || ['spamhaus-drop', 'spamhaus-dropv6', 'emergingthreats-compromised', 'cins-army'].includes(f.preset ?? ''));
    const dcFeeds = feeds.filter((f) => f.kind === 'datacenter' || ['datacenters-ipv4', 'server-ips'].includes(f.preset ?? ''));
    const geoASN = config?.identity?.geoip?.asn?.preset || config?.identity?.geoip?.asn?.url || config?.identity?.geoip_asn_mmdb;

    return [
      {
        id: 'pow',
        label: 'PoW Wall',
        state: enforceGlobal ? powLabel : `${powLabel} (watch)`,
        color: enforceGlobal ? 'teal' : 'yellow',
        tip: 'Proof-of-work challenge wall stopping non-browser and automated scrapers.',
        icon: <IconCpu size={14} />,
        onClick: openProt('scoring'),
      },
      {
        id: 'auto',
        label: 'Headless Check',
        state: autoMode === 'off' ? 'Off' : autoMode === 'enforce' && enforceGlobal ? 'Enforcing' : autoMode === 'step_up' && enforceGlobal ? asks : 'Observing',
        color: autoMode === 'off' ? 'gray' : autoMode === 'enforce' && enforceGlobal ? 'teal' : autoMode === 'step_up' && enforceGlobal ? 'orange' : 'yellow',
        tip: 'Detects Playwright, Puppeteer, and Selenium browsers during challenge verification.',
        icon: <IconRobot size={14} />,
        onClick: openProt('scoring'),
      },
      {
        id: 'interaction',
        label: 'Faked-input Check',
        state: interMode === 'off' ? 'Off' : interMode === 'step_up' && enforceGlobal ? asks : 'Observing',
        color: interMode === 'off' ? 'gray' : interMode === 'step_up' && enforceGlobal ? 'orange' : 'yellow',
        tip: 'Notices input a script faked on the challenge page (scripted events, robotic movement or timing). Observe counts it; Hold asks the visitor to press and hold a button (or type a code, if the first step is set to Code).',
        icon: <IconRobot size={14} />,
        onClick: openProt('scoring'),
      },
      {
        id: 'waf',
        label: 'Coraza WAF',
        state: !wafEnabled ? 'Off' : wafMode === 'enforce' && enforceGlobal ? 'Enforcing' : 'Observing',
        color: !wafEnabled ? 'gray' : wafMode === 'enforce' && enforceGlobal ? 'teal' : 'yellow',
        tip: 'OWASP Core Rule Set inspection for SQLi, XSS, and RCE payloads.',
        icon: <IconShieldLock size={14} />,
        onClick: openProt('waf'),
      },
      {
        id: 'traps',
        label: 'Trap Paths',
        state: !trapsOn ? 'Off' : enforceGlobal ? trapsAction : 'Watch-only',
        color: !trapsOn ? 'gray' : enforceGlobal ? 'teal' : 'yellow',
        tip: 'Instant auto-ban or refusal for scanners hitting decoy WordPress or dotfile paths.',
        icon: <IconBug size={14} />,
        onClick: openProt('traps'),
      },
      {
        id: 'feeds',
        label: 'Threat Lists',
        state: blockFeeds.length > 0 ? `${blockFeeds.length} active` : 'Off',
        color: blockFeeds.length > 0 ? 'teal' : 'gray',
        tip: 'Community threat blocklists (Spamhaus DROP, Emerging Threats, CINS Army).',
        icon: <IconFlame size={14} />,
        onClick: openProt('feeds'),
      },
      {
        id: 'datacenter',
        label: 'Datacenter Intel',
        state: dcFeeds.length > 0 ? `${dcFeeds.length} feed(s)` : 'Off',
        color: dcFeeds.length > 0 ? 'violet' : 'gray',
        tip: 'Identifies and scores traffic from cloud providers and hosting networks.',
        icon: <IconCloudComputing size={14} />,
        onClick: openProt('feeds'),
      },
      {
        id: 'geoip',
        label: 'Auto-ASN',
        state: geoASN ? 'Active' : 'Off',
        color: geoASN ? 'teal' : 'gray',
        tip: 'Local in-memory ASN, network org, and country lookup for web & router events.',
        icon: <IconWorld size={14} />,
        onClick: () => onNavigate('proxy'),
      },
    ];
  }, [config, status, onNavigate, onOpenProtectionTab]);

  const { web, router, methods, top_asns: topASNs, top_countries: topCountries, timeline } = effectiveSummary;
  const unpassedChallenges = Math.max(0, web.challenged - web.challenge_solved);
  // Only count visits (denied + unpassed challenges); failed challenges are inside unpassedChallenges, and token replays are not visits.
  const webNeutralized = web.denied + unpassedChallenges;
  const mitigatedShare = web.total > 0 ? Math.min(100, Math.round((webNeutralized / web.total) * 100)) : 0;
  const challengeStopPct = web.challenged > 0 ? Math.round(web.challenge_stop_rate * 1000) / 10 : null;
  const dcTrafficPct = web.total > 0 ? Math.round((web.datacenter_requests / web.total) * 100) : 0;

  const recent = events.slice(0, 10);
  const siteActivity = status?.route_activity ?? [];
  const catchAllHits = catchAllTrafficHits(status, events, routes);

  // Open Events on the same time window the Overview shows, when saved history can answer for it;
  // otherwise on the live buffer.
  const drillEvents = (preset: string | EventsPreset) => {
    if (!onFilterEvents) {
      onNavigate('events');
      return;
    }
    const base: EventsPreset = typeof preset === 'string' ? { query: preset } : preset;
    onFilterEvents(usingFallback ? base : { ...base, range: displayedWindow });
  };
  // Does any profile a route uses challenge or block datacenter traffic?
  const datacenterActionOn = (() => {
    const used = new Set((routes ?? []).map((r) => r.profile || 'default'));
    if (used.size === 0) used.add('default');
    return Array.from(used).some((name) => {
      const p = config?.policies?.profiles?.[name];
      return (
        (p?.presets ?? []).includes('datacenter-challenge') ||
        (p?.rules ?? []).some((r) => (r.tags ?? []).includes('feed:datacenter') && (r.action === 'deny' || (r.weight ?? 0) > 0))
      );
    });
  })();
  const openProtection = (sub: ProtectionTab) => {
    if (onOpenProtectionTab) onOpenProtectionTab(sub);
    else onNavigate('protection');
  };

  const displayedWindow = summary && !usingFallback ? (summaryWindow ?? windowPreset) : windowPreset;
  const isStaleWindow = Boolean(summaryError && summary && !usingFallback && summaryWindow && summaryWindow !== windowPreset);

  return (
    <Stack gap="md">
      <PageHeader
        title="Protection Monitor"
        description={
          usingFallback
            ? `Live situational awareness from buffered events (API ${caps?.api_version ?? 'v1'}).`
            : summaryError && !summary
              ? `Live buffered events shown while the ${windowPreset} summary is unavailable.`
              : `Real-time defense posture and threat breakdown across your routes (${displayedWindow} window).`
        }
        rightSection={
          <Group gap="xs" wrap="wrap">
            <SegmentedControl
              size="xs"
              value={windowPreset}
              onChange={(v) => setWindowPreset(v as WindowPreset)}
              data={[
                { value: '1h', label: '1h' },
                { value: '6h', label: '6h' },
                { value: '24h', label: '24h' },
                { value: '7d', label: '7d' },
              ]}
            />
            <Tooltip label="Refresh summary" withArrow>
              <ActionIcon variant="light" size="md" onClick={() => setTick((t) => t + 1)} aria-label="Refresh summary">
                {summaryLoading ? <Loader size={14} /> : <IconRefresh size={15} />}
              </ActionIcon>
            </Tooltip>
            <Button variant="light" size="xs" rightSection={<IconArrowRight size={14} />} onClick={() => onNavigate('explain')}>
              Test request
            </Button>
            <Button variant="filled" size="xs" rightSection={<IconArrowRight size={14} />} onClick={() => onNavigate('decisions')}>
              Bans ({decisions.length})
            </Button>
          </Group>
        }
      />

      {/* Active Shields Posture Strip */}
      {summaryError && (
        <Alert color="yellow" variant="light" py="xs">
          <Text size="xs">
            {isStaleWindow
              ? `Could not load the ${windowPreset} protection summary (${summaryError}). Still showing the last ${summaryWindow} snapshot.`
              : !summary
                ? `Could not load the ${windowPreset} protection summary (${summaryError}). Showing buffered live events instead.`
                : `Could not refresh the ${windowPreset} protection summary (${summaryError}). Showing the last ${displayedWindow} snapshot.`}
          </Text>
        </Alert>
      )}
      <Card withBorder padding="sm">
        <Group justify="space-between" align="center" gap="xs" mb="xs" wrap="wrap">
          <Group gap={6}>
            <IconShieldCheck size={16} color="var(--mantine-color-teal-5)" />
            <Text size="xs" fw={700} tt="uppercase" c="dimmed">
              Active defense posture
            </Text>
          </Group>
          <Group gap="xs">
            <Badge size="xs" variant="dot" color={status?.ready ? 'teal' : 'red'}>
              {status ? (status.ready ? `Ready · ${formatUptime(status.uptime_seconds)}` : 'Draining') : 'Connecting'}
            </Badge>
            <Badge size="xs" variant="light" color={status?.enforcement === 'shadow' ? 'yellow' : 'teal'}>
              {status?.enforcement === 'shadow' ? 'Global watch-only' : 'Global enforce'}
            </Badge>
          </Group>
        </Group>
        <Group gap="xs" wrap="wrap">
          {shields.map((sh) => (
            <Tooltip key={sh.id} label={`${sh.tip} Click to configure.`} withArrow>
              <UnstyledButton onClick={sh.onClick}>
                <Paper
                  withBorder
                  px="xs"
                  py={5}
                  radius="md"
                  style={{ transition: 'border-color 120ms ease' }}
                >
                  <Group gap={6} wrap="nowrap">
                    <Box c={sh.color === 'gray' ? 'dimmed' : `${sh.color}.5`} style={{ display: 'flex' }}>
                      {sh.icon}
                    </Box>
                    <Text size="xs" fw={600}>
                      {sh.label}
                    </Text>
                    <Badge size="xs" variant="light" color={sh.color}>
                      {sh.state}
                    </Badge>
                  </Group>
                </Paper>
              </UnstyledButton>
            </Tooltip>
          ))}
        </Group>
      </Card>

      {/* Hero KPI Row */}
      <SimpleGrid cols={{ base: 1, sm: 2, lg: 4 }} spacing="md">
        <Card withBorder padding="md" style={{ cursor: 'pointer' }} onClick={() => drillEvents({ outcome: 'stopped' })} data-testid="card-stopped">
          <Group justify="space-between" align="center">
            <Text size="xs" tt="uppercase" fw={700} c="dimmed">
              Web threats stopped
            </Text>
            <Badge color={webNeutralized > 0 ? 'red' : 'teal'} variant="light" size="xs">
              {mitigatedShare}% of web
            </Badge>
          </Group>
          <Group align="baseline" gap="xs" mt="xs">
            <Text size="28px" fw={800} lh={1}>
              {webNeutralized.toLocaleString()}
            </Text>
            <Text size="xs" c="dimmed">
              of {web.total.toLocaleString()} web reqs
            </Text>
          </Group>
          <Text size="xs" c="dimmed" mt="xs">
            {web.denied.toLocaleString()} blocked · {unpassedChallenges.toLocaleString()} bounced · {web.allowed.toLocaleString()} allowed
          </Text>
        </Card>

        <Card withBorder padding="md" style={{ cursor: 'pointer' }} onClick={() => drillEvents({ outcome: 'challenged' })} data-testid="card-challenged">
          <Group justify="space-between" align="center">
            <Text size="xs" tt="uppercase" fw={700} c="dimmed">
              Challenge wall stop rate
            </Text>
            <Group gap={4} wrap="nowrap">
              <Badge color="orange" variant="light" size="xs">
                {config?.challenge?.default_kind === 'pow-argon2id' ? 'Argon2id' : 'PoW'}
              </Badge>
              <Tooltip label="Open Protection, Challenge wall" withArrow>
                <ActionIcon
                  size="xs"
                  variant="subtle"
                  aria-label="Open Challenge wall settings"
                  onClick={(e) => {
                    e.stopPropagation();
                    openProtection('scoring');
                  }}
                >
                  <IconSettings size={14} />
                </ActionIcon>
              </Tooltip>
            </Group>
          </Group>
          <Group align="baseline" gap="xs" mt="xs">
            <Text size="28px" fw={800} lh={1}>
              {challengeStopPct !== null ? `${challengeStopPct}%` : '—'}
            </Text>
            <Text size="xs" c="dimmed">
              {web.challenged.toLocaleString()} issued
            </Text>
          </Group>
          <Progress.Root size={6} radius="xl" mt="xs">
            <Progress.Section value={challengeStopPct ?? 0} color="orange" />
            <Progress.Section value={challengeStopPct !== null ? 100 - challengeStopPct : 0} color="teal" />
          </Progress.Root>
          {web.challenged === 0 && (
            <Text size="xs" c="orange" mt={6} data-testid="hint-headless">
              Headless checks only run when a visitor solves a challenge: 0 runs so far because no challenges have fired yet.
            </Text>
          )}
          <Text size="xs" c="dimmed" mt={6}>
            {web.challenge_solved.toLocaleString()} solved · {web.challenge_failed.toLocaleString()} failed · {web.replayed.toLocaleString()} replay
          </Text>
        </Card>

        <Card withBorder padding="md" style={{ cursor: 'pointer' }} onClick={() => drillEvents({ datacenter: true })} data-testid="card-datacenter">
          <Group justify="space-between" align="center">
            <Text size="xs" tt="uppercase" fw={700} c="dimmed">
              Datacenter &amp; cloud
            </Text>
            <Group gap={4} wrap="nowrap">
              <Badge color="violet" variant="light" size="xs">
                {dcTrafficPct}% share
              </Badge>
              <Tooltip label="Open Protection, IP lists & crawlers" withArrow>
                <ActionIcon
                  size="xs"
                  variant="subtle"
                  aria-label="Open IP lists and crawlers settings"
                  onClick={(e) => {
                    e.stopPropagation();
                    openProtection('feeds');
                  }}
                >
                  <IconSettings size={14} />
                </ActionIcon>
              </Tooltip>
            </Group>
          </Group>
          <Group align="baseline" gap="xs" mt="xs">
            <Text size="28px" fw={800} lh={1}>
              {web.datacenter_blocked.toLocaleString()}
            </Text>
            <Text size="xs" c="dimmed">
              mitigated
            </Text>
          </Group>
          {web.datacenter_requests > 0 && web.datacenter_blocked === 0 && !datacenterActionOn && (
            <Text
              size="xs"
              c="orange"
              mt="xs"
              data-testid="hint-datacenter"
              style={{ cursor: 'pointer', textDecoration: 'underline' }}
              onClick={(e) => {
                e.stopPropagation();
                openProtection('feeds');
              }}
            >
              Tagging only: switch Datacenter action to Challenge to stop cloud scrapers.
            </Text>
          )}
          <Text size="xs" c="dimmed" mt="xs">
            {web.datacenter_requests.toLocaleString()} datacenter visits seen · cloud &amp; hosting networks
          </Text>
        </Card>

        <Card withBorder padding="md" style={{ cursor: 'pointer' }} onClick={() => onNavigate('decisions')}>
          <Group justify="space-between" align="center">
            <Text size="xs" tt="uppercase" fw={700} c="dimmed">
              Active bans &amp; perimeter
            </Text>
            <Badge color={caps?.writable ? 'indigo' : 'gray'} variant="light" size="xs">
              {status?.routes ?? 0} route(s)
            </Badge>
          </Group>
          <Group align="baseline" gap="xs" mt="xs">
            <Text size="28px" fw={800} lh={1}>
              {decisions.length.toLocaleString()}
            </Text>
            <Text size="xs" c="dimmed">
              active bans
            </Text>
          </Group>
          <Text size="xs" c="dimmed" mt="xs">
            {decisions.filter((d) => d.automated).length} auto · {decisions.filter((d) => !d.automated).length} manual
            {router.firewall_drops > 0 ? ` · ${router.firewall_drops.toLocaleString()} WAN drops` : ''}
          </Text>
        </Card>
      </SimpleGrid>

      <CatchAllNotice
        hits={catchAllHits}
        onAddHost={onAddSiteForHost}
        onReviewSites={() => onNavigate('sites')}
      />

      {/* Main Analytics Row: Timeline + Blocked by Method */}
      <Grid gutter="md">
        <Grid.Col span={{ base: 12, lg: 8 }}>
          <Card withBorder padding="md" h="100%">
            <Stack gap="xs" h="100%">
              <Group justify="space-between" align="center" wrap="wrap" gap="xs">
                <div>
                  <Text fw={600} size="sm">
                    Traffic &amp; mitigation timeline
                  </Text>
                  <Text size="xs" c="dimmed">
                    Web traffic decisions over the last {windowPreset}
                    {effectiveSummary.truncated ? ' (capped at newest 50,000 events)' : ''}.
                  </Text>
                </div>
                {router.firewall_drops > 0 && (
                  <Switch
                    size="xs"
                    color="violet"
                    label={`Overlay router drops (${router.firewall_drops.toLocaleString()})`}
                    checked={showRouterSeries}
                    onChange={(e) => setShowRouterSeries(e.currentTarget.checked)}
                  />
                )}
              </Group>
              <ProtectionTimelineChart
                timeline={timeline}
                showRouter={showRouterSeries}
                multiDay={windowPreset === '7d'}
                height={290}
              />
            </Stack>
          </Card>
        </Grid.Col>

        <Grid.Col span={{ base: 12, lg: 4 }}>
          <Card withBorder padding="md" h="100%">
            <Stack gap="xs">
              <div>
                <Text fw={600} size="sm">
                  Blocked by method
                </Text>
                <Text size="xs" c="dimmed">
                  How Aegis stopped scrapers and attacks (excluding router drops).
                </Text>
              </div>
              <MethodsBreakdown methods={methods} onSelectMethod={drillEvents} />
            </Stack>
          </Card>
        </Grid.Col>
      </Grid>

      {/* Network Intelligence Row: Top Offending ASNs + Countries / Router Perimeter */}
      <Grid gutter="md">
        <Grid.Col span={{ base: 12, lg: 7 }}>
          <Card withBorder padding="md" h="100%">
            <Stack gap="sm">
              <Group justify="space-between" align="center">
                <Group gap={6}>
                  <IconNetwork size={16} color="var(--mantine-color-indigo-4)" />
                  <div>
                    <Text fw={600} size="sm">
                      Top offending networks (ASNs)
                    </Text>
                    <Text size="xs" c="dimmed">
                      Networks generating the most blocks and challenges — click any row to inspect events.
                    </Text>
                  </div>
                </Group>
              </Group>

              {topASNs.length === 0 ? (
                <Text size="sm" c="dimmed" py="md">
                  No ASN traffic recorded in this window yet.
                </Text>
              ) : (
                <Table.ScrollContainer minWidth={480}>
                  <Table striped highlightOnHover verticalSpacing={6} horizontalSpacing="xs">
                    <Table.Thead>
                      <Table.Tr>
                        <Table.Th>Network</Table.Th>
                        <Table.Th w={110}>Type</Table.Th>
                        <Table.Th w={90} ta="right">
                          Mitigated
                        </Table.Th>
                        <Table.Th w={110}>Block rate</Table.Th>
                      </Table.Tr>
                    </Table.Thead>
                    <Table.Tbody>
                      {topASNs.slice(0, 8).map((a) => {
                        const mitigated = a.blocked + a.challenged;
                        const rate = a.total > 0 ? Math.min(100, Math.round((mitigated / a.total) * 100)) : 0;
                        return (
                          <Table.Tr
                            key={a.asn}
                            style={{ cursor: 'pointer' }}
                            onClick={() => drillEvents(`AS${a.asn}`)}
                          >
                            <Table.Td>
                              <Group gap={6} wrap="nowrap">
                                <Code fw={600}>AS{a.asn}</Code>
                                <Text size="xs" truncate="end" maw={220} title={a.asn_org || ''}>
                                  {a.asn_org || 'Unknown org'}
                                </Text>
                              </Group>
                            </Table.Td>
                            <Table.Td>
                              {a.datacenter ? (
                                <Badge size="xs" variant="light" color="violet">
                                  Datacenter
                                </Badge>
                              ) : (
                                <Badge size="xs" variant="light" color="gray">
                                  Network
                                </Badge>
                              )}
                            </Table.Td>
                            <Table.Td ta="right">
                              <Text size="xs" fw={700} ff="monospace">
                                {mitigated.toLocaleString()} / {a.total.toLocaleString()}
                              </Text>
                            </Table.Td>
                            <Table.Td>
                              <Group gap={6} wrap="nowrap">
                                <Progress value={rate} size={6} radius="xl" color={rate >= 80 ? 'red' : rate >= 40 ? 'orange' : 'teal'} style={{ flex: 1 }} />
                                <Text size="xs" c="dimmed" w={32} ta="right" ff="monospace">
                                  {rate}%
                                </Text>
                              </Group>
                            </Table.Td>
                          </Table.Tr>
                        );
                      })}
                    </Table.Tbody>
                  </Table>
                </Table.ScrollContainer>
              )}
            </Stack>
          </Card>
        </Grid.Col>

        <Grid.Col span={{ base: 12, lg: 5 }}>
          <Stack gap="md" h="100%">
            <Card withBorder padding="md" style={{ flex: 1 }}>
              <Stack gap="xs">
                <div>
                  <Text fw={600} size="sm">
                    Top offending countries
                  </Text>
                  <Text size="xs" c="dimmed">
                    Click a country bar to filter matching events.
                  </Text>
                </div>
                <TopCountriesChart countries={topCountries} onSelectCountry={(cc) => drillEvents(`country:${cc}`)} height={210} />
              </Stack>
            </Card>

            {router.firewall_drops > 0 && (
              <Card withBorder padding="sm" style={{ cursor: 'pointer' }} onClick={() => drillEvents('firewall.drop')}>
                <Group justify="space-between" align="center" wrap="nowrap">
                  <Group gap="sm" wrap="nowrap">
                    <IconRouter size={20} color="var(--mantine-color-violet-4)" />
                    <div>
                      <Text size="sm" fw={600}>
                        Router perimeter (WAN drops)
                      </Text>
                      <Text size="xs" c="dimmed">
                        Tracked separately from website protection so port scans don&apos;t distort site metrics.
                      </Text>
                    </div>
                  </Group>
                  <Stack gap={0} align="flex-end" style={{ flexShrink: 0 }}>
                    <Text size="lg" fw={800} ff="monospace">
                      {router.firewall_drops.toLocaleString()}
                    </Text>
                    <Text size="xs" c="dimmed">
                      {router.unique_ips.toLocaleString()} scanner IPs
                    </Text>
                  </Stack>
                </Group>
              </Card>
            )}
          </Stack>
        </Grid.Col>
      </Grid>

      {(status?.unmatched?.requests ?? 0) > 0 && (
        <Card withBorder padding="md">
          <Group justify="space-between" align="flex-start" mb="xs" wrap="wrap">
            <div>
              <Text fw={600} size="sm">
                Unmatched hostnames ({status?.unmatched?.requests} requests)
              </Text>
              <Text size="xs" c="dimmed">
                These hosts reached Aegis with no matching site and returned 404. Click a host to add a site for it.
              </Text>
            </div>
          </Group>
          <Group gap="xs">
            {status?.unmatched?.hosts.map((u) => (
              <Tooltip key={u.host} label={`Last seen ${formatAge(u.last_request_at)}. Click to add site.`} withArrow>
                <Badge
                  variant="light"
                  color="orange"
                  leftSection={<IconPlus size={11} />}
                  style={{ cursor: plainHostname(u.host) ? 'pointer' : 'default' }}
                  onClick={() => plainHostname(u.host) && onAddSiteForHost(u.host)}
                >
                  {u.host || '(no host)'} · {u.requests}
                </Badge>
              </Tooltip>
            ))}
          </Group>
        </Card>
      )}

      {siteActivity.length > 0 && (
        <Card withBorder padding="md">
          <Group justify="space-between" mb="sm">
            <div>
              <Text fw={600} size="sm">
                Protected routes ({siteActivity.length})
              </Text>
              <Text size="xs" c="dimmed">
                Click a site to inspect routing, WAF mode, and headers.
              </Text>
            </div>
            <Button variant="subtle" size="xs" rightSection={<IconArrowRight size={14} />} onClick={() => onNavigate('sites')}>
              Manage routes
            </Button>
          </Group>
          <SimpleGrid cols={{ base: 1, sm: 2, md: 4 }} spacing="sm">
            {siteActivity.map((s) => {
              const catchAll = isCatchAllHosts(s.hosts);
              return (
                <Paper
                  key={s.name}
                  withBorder
                  p="sm"
                  radius="md"
                  style={{ cursor: 'pointer' }}
                  onClick={() => onOpenSite(s.name)}
                >
                  <Group justify="space-between" wrap="nowrap" gap="xs" mb={4}>
                    <Text size="sm" fw={600} truncate="end">
                      {s.name}
                    </Text>
                    <Group gap={4} wrap="nowrap">
                      {catchAll && (
                        <Badge size="xs" variant="light" color="gray">
                          catch-all
                        </Badge>
                      )}
                      <Badge size="xs" variant="light" color={s.mode === 'shadow' ? 'gray' : 'teal'}>
                        {s.mode === 'shadow' ? 'watch only' : 'enforce'}
                      </Badge>
                    </Group>
                  </Group>
                  <Text size="xs" c="dimmed" truncate="end">
                    {s.hosts?.length ? s.hosts.join(', ') : '*'}
                  </Text>
                  <Text size="xs" c="dimmed" mt={4}>
                    {s.requests} req · {s.last_request_at ? formatAge(s.last_request_at) : 'none since start'}
                  </Text>
                </Paper>
              );
            })}
          </SimpleGrid>
        </Card>
      )}

      <Card withBorder padding="md">
        <Group justify="space-between" mb="sm">
          <Text fw={600} size="sm">
            Latest live activity
          </Text>
          <Button variant="subtle" size="xs" rightSection={<IconArrowRight size={14} />} onClick={() => onNavigate('events')}>
            Open events
          </Button>
        </Group>
        {recent.length === 0 ? (
          <Text size="sm" c="dimmed">
            No events recorded yet. Send traffic through Aegis to see live decisions.
          </Text>
        ) : (
          <Table.ScrollContainer minWidth={720}>
            <Table striped highlightOnHover verticalSpacing="xs">
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Time</Table.Th>
                  <Table.Th>Event</Table.Th>
                  <Table.Th>Host</Table.Th>
                  <Table.Th>Client IP</Table.Th>
                  <Table.Th>Network</Table.Th>
                  <Table.Th>Action</Table.Th>
                  <Table.Th>Score</Table.Th>
                  <Table.Th>Reason</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {recent.map((ev, i) => (
                  <Table.Tr key={`${ev._seq ?? i}-${ev.timestamp}`}>
                    <Table.Td>
                      <Text size="xs" c="dimmed" ff="monospace">
                        {new Date(ev.timestamp).toLocaleTimeString(undefined, { hour12: false })}
                      </Text>
                    </Table.Td>
                    <Table.Td>
                      <Badge size="xs" color={eventKindColor(ev.kind)} variant="light">
                        {ev.kind}
                      </Badge>
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs" ff="monospace" truncate="end" maw={150}>
                        {ev.host || '-'}
                      </Text>
                    </Table.Td>
                    <Table.Td>
                      <Code>{ev.client_ip || '-'}</Code>
                    </Table.Td>
                    <Table.Td>
                      <Group gap={4} wrap="nowrap">
                        <Text size="xs" ff="monospace">
                          {ev.asn ? `AS${ev.asn}` : '-'}
                        </Text>
                        {ev.asn_org && (
                          <Text size="xs" c="dimmed" truncate="end" maw={110} title={ev.asn_org}>
                            {ev.asn_org}
                          </Text>
                        )}
                        {ev.datacenter && (
                          <Badge size="xs" variant="light" color="violet">
                            DC
                          </Badge>
                        )}
                        {ev.country && (
                          <Text size="xs" c="dimmed">
                            {ev.country}
                          </Text>
                        )}
                      </Group>
                    </Table.Td>
                    <Table.Td>
                      {ev.action ? (
                        <Badge size="xs" color={actionColor(ev.action)} variant="dot">
                          {ev.action}
                        </Badge>
                      ) : (
                        '-'
                      )}
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs" fw={600}>
                        {ev.score}
                      </Text>
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs" c="dimmed" truncate="end" maw={220} title={ev.reason || ''}>
                        {ev.reason || '-'}
                      </Text>
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </Table.ScrollContainer>
        )}
      </Card>
    </Stack>
  );
}
