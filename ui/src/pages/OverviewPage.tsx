import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ActionIcon,
  Alert,
  Badge,
  Box,
  Button,
  Code,
  Grid,
  Group,
  Loader,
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
  IconPlus,
  IconRefresh,
  IconRobot,
  IconRouter,
  IconSettings,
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
import { EmptyState, SectionCard, StatusBadge } from '../components/ui';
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
    const asks = config?.challenge?.step_up?.first === 'code' ? 'Step-up: Code' : 'Step-up: Hold';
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
        color: enforceGlobal ? 'teal' : 'blue',
        tip: 'Proof-of-work challenge wall stopping non-browser and automated scrapers.',
        icon: <IconCpu size={14} />,
        onClick: openProt('scoring'),
      },
      {
        id: 'auto',
        label: 'Headless Check',
        state: autoMode === 'off' ? 'Off' : autoMode === 'enforce' && enforceGlobal ? 'Enforcing' : autoMode === 'step_up' && enforceGlobal ? asks : 'Observing',
        color: autoMode === 'off' ? 'gray' : (autoMode === 'enforce' || autoMode === 'step_up') && enforceGlobal ? 'teal' : 'blue',
        tip: 'Detects Playwright, Puppeteer, and Selenium browsers during challenge verification.',
        icon: <IconRobot size={14} />,
        onClick: openProt('scoring'),
      },
      {
        id: 'interaction',
        label: 'Faked-input Check',
        state: interMode === 'off' ? 'Off' : interMode === 'step_up' && enforceGlobal ? asks : 'Observing',
        color: interMode === 'off' ? 'gray' : interMode === 'step_up' && enforceGlobal ? 'teal' : 'blue',
        tip: 'Detects scripted input, straight-line pointer paths, and machine-exact timing during proof-of-work.',
        icon: <IconRobot size={14} />,
        onClick: openProt('scoring'),
      },
      {
        id: 'waf',
        label: 'Coraza WAF',
        state: !wafEnabled ? 'Off' : wafMode === 'enforce' && enforceGlobal ? 'Enforcing' : 'Observing',
        color: !wafEnabled ? 'gray' : wafMode === 'enforce' && enforceGlobal ? 'teal' : 'blue',
        tip: 'OWASP Core Rule Set inspection for SQLi, XSS, and RCE payloads.',
        icon: <IconShieldLock size={14} />,
        onClick: openProt('waf'),
      },
      {
        id: 'traps',
        label: 'Trap Paths',
        state: !trapsOn ? 'Off' : enforceGlobal ? trapsAction : 'Watch-only',
        color: !trapsOn ? 'gray' : enforceGlobal ? 'teal' : 'blue',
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
        color: dcFeeds.length > 0 ? 'teal' : 'gray',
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

  const { web, router, methods, top_asns: topASNs, top_countries: topCountries, top_paths: topPaths = [], timeline } = effectiveSummary;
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
        (p?.presets ?? []).includes('datacenter-deny') ||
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
      <div className="aegis-page">
      <PageHeader
        title="Overview"
        description={
          usingFallback
            ? `Live traffic and defense summary from recent events (API ${caps?.api_version ?? 'v1'}).`
            : summaryError && !summary
              ? `Showing recent in-memory events while the ${windowPreset} summary is unavailable.`
              : `Traffic, challenges, and blocks across all routes (${displayedWindow} window).`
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
              <ActionIcon variant="default" size="md" onClick={() => setTick((t) => t + 1)} aria-label="Refresh summary">
                {summaryLoading ? <Loader size={14} /> : <IconRefresh size={15} />}
              </ActionIcon>
            </Tooltip>
            <Button variant="default" size="xs" rightSection={<IconArrowRight size={14} />} onClick={() => onNavigate('explain')}>
              Test request
            </Button>
            <Button variant="filled" size="xs" rightSection={<IconArrowRight size={14} />} onClick={() => onNavigate('decisions')}>
              Bans ({decisions.length})
            </Button>
          </Group>
        }
      />

      {summaryError && (
        <Alert color="yellow" variant="light" py="xs">
          <Text size="xs">
            {isStaleWindow
              ? `Could not load the ${windowPreset} summary (${summaryError}). Showing the last ${summaryWindow} snapshot.`
              : !summary
                ? `Could not load the ${windowPreset} summary (${summaryError}). Showing buffered live events instead.`
                : `Could not refresh the ${windowPreset} summary (${summaryError}). Showing the last ${displayedWindow} snapshot.`}
          </Text>
        </Alert>
      )}
      <SectionCard
        title="Active protections"
        rightSection={
          <Group gap="xs">
            <Badge size="xs" variant="dot" color={status?.ready ? 'teal' : 'red'}>
              {status ? (status.ready ? `Ready · ${formatUptime(status.uptime_seconds)}` : 'Draining') : 'Connecting'}
            </Badge>
            <StatusBadge size="xs" tone={status?.enforcement === 'shadow' ? 'watch' : 'enforce'}>
              {status?.enforcement === 'shadow' ? 'Global watch only' : 'Global enforce'}
            </StatusBadge>
          </Group>
        }
      >
        <Group gap="xs" wrap="wrap">
          {shields.map((sh) => (
            <Tooltip key={sh.id} label={`${sh.tip} Click to configure.`} withArrow>
              <UnstyledButton onClick={sh.onClick} className="aegis-shield-pill">
                <Box c={sh.color === 'gray' ? 'dimmed' : `${sh.color}.5`} className="aegis-icon-inline">
                  {sh.icon}
                </Box>
                <Text size="xs" fw={600}>
                  {sh.label}
                </Text>
                <Badge size="xs" variant="light" color={sh.color}>
                  {sh.state}
                </Badge>
              </UnstyledButton>
            </Tooltip>
          ))}
        </Group>
      </SectionCard>

      {/* Hero KPI Row */}
      <SimpleGrid cols={{ base: 1, sm: 2, lg: 4 }} spacing="sm">
        <div className="aegis-stat-cell aegis-stat-cell--interactive" onClick={() => drillEvents({ outcome: 'stopped' })} data-testid="card-stopped">
          <Group justify="space-between" align="center">
            <span className="aegis-stat-label">Web threats stopped</span>
            <Badge color={webNeutralized > 0 ? 'red' : 'teal'} variant="light" size="xs">
              {mitigatedShare}% of web
            </Badge>
          </Group>
          <Group align="baseline" gap="xs" mt={4}>
            <Text className="aegis-stat-value">{webNeutralized.toLocaleString()}</Text>
            <Text size="xs" c="dimmed">of {web.total.toLocaleString()} web reqs</Text>
          </Group>
          <div className="aegis-stat-hint">
            {web.denied.toLocaleString()} blocked · {unpassedChallenges.toLocaleString()} bounced · {web.allowed.toLocaleString()} allowed
          </div>
        </div>

        <div className="aegis-stat-cell aegis-stat-cell--interactive" onClick={() => drillEvents({ outcome: 'challenged' })} data-testid="card-challenged">
          <Group justify="space-between" align="center">
            <span className="aegis-stat-label">Challenge wall stop rate</span>
            <Group gap={4} wrap="nowrap">
              <Badge variant="default" size="xs">
                {config?.challenge?.default_kind === 'pow-argon2id' ? 'Argon2id' : 'PoW'}
              </Badge>
              <Tooltip label="Open Protection → Scoring & challenges" withArrow>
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
          <Group align="baseline" gap="xs" mt={4}>
            <Text className="aegis-stat-value">{challengeStopPct !== null ? `${challengeStopPct}%` : '—'}</Text>
            <Text size="xs" c="dimmed">{web.challenged.toLocaleString()} issued</Text>
          </Group>
          <Progress.Root size={5} radius="xs" mt={4}>
            <Progress.Section value={challengeStopPct ?? 0} color="teal" />
            <Progress.Section value={challengeStopPct !== null ? 100 - challengeStopPct : 0} color="gray" />
          </Progress.Root>
          {web.challenged === 0 && (
            <div className="aegis-stat-hint" data-testid="hint-headless">
              Browser checks run only when a challenge fires (0 issued in this window).
            </div>
          )}
          <div className="aegis-stat-hint">
            {web.challenge_solved.toLocaleString()} solved · {web.challenge_failed.toLocaleString()} failed · {web.replayed.toLocaleString()} replay
          </div>
        </div>

        <div className="aegis-stat-cell aegis-stat-cell--interactive" onClick={() => drillEvents({ datacenter: true })} data-testid="card-datacenter">
          <Group justify="space-between" align="center">
            <span className="aegis-stat-label">Datacenter &amp; cloud</span>
            <Group gap={4} wrap="nowrap">
              <Badge variant="default" size="xs">{dcTrafficPct}% share</Badge>
              <Tooltip label="Open Protection → IP lists" withArrow>
                <ActionIcon
                  size="xs"
                  variant="subtle"
                  aria-label="Open IP lists settings"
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
          <Group align="baseline" gap="xs" mt={4}>
            <Text className="aegis-stat-value">{web.datacenter_blocked.toLocaleString()}</Text>
            <Text size="xs" c="dimmed">mitigated</Text>
          </Group>
          {web.datacenter_requests > 0 && web.datacenter_blocked === 0 && !datacenterActionOn && (
            <Text
              size="xs"
              c="blue"
              mt={2}
              data-testid="hint-datacenter"
              className="aegis-link-action"
              onClick={(e) => {
                e.stopPropagation();
                openProtection('feeds');
              }}
            >
              Tagging only: switch Datacenter action to Challenge to stop cloud scrapers.
            </Text>
          )}
          <div className="aegis-stat-hint">
            {web.datacenter_requests.toLocaleString()} cloud &amp; hosting visits seen
          </div>
        </div>

        <div className="aegis-stat-cell aegis-stat-cell--interactive" onClick={() => onNavigate('decisions')}>
          <Group justify="space-between" align="center">
            <span className="aegis-stat-label">Active bans &amp; perimeter</span>
            <Badge variant="default" size="xs">{status?.routes ?? 0} route(s)</Badge>
          </Group>
          <Group align="baseline" gap="xs" mt={4}>
            <Text className="aegis-stat-value">{decisions.length.toLocaleString()}</Text>
            <Text size="xs" c="dimmed">active bans</Text>
          </Group>
          <div className="aegis-stat-hint">
            {decisions.filter((d) => d.automated).length} auto · {decisions.filter((d) => !d.automated).length} manual
            {router.firewall_drops > 0 ? ` · ${router.firewall_drops.toLocaleString()} WAN drops` : ''}
          </div>
        </div>
      </SimpleGrid>

      <CatchAllNotice
        hits={catchAllHits}
        onAddHost={onAddSiteForHost}
        onReviewSites={() => onNavigate('sites')}
      />

      {/* Main Analytics Row */}
      <Grid gutter="md">
        <Grid.Col span={{ base: 12, lg: 8 }}>
          <SectionCard
            title="Traffic & mitigation timeline"
            description={`Web traffic decisions over the last ${windowPreset}${effectiveSummary.truncated ? ' (capped at newest 50,000 events)' : ''}.`}
            rightSection={
              router.firewall_drops > 0 ? (
                <Switch
                  size="xs"
                  label={`Overlay router drops (${router.firewall_drops.toLocaleString()})`}
                  checked={showRouterSeries}
                  onChange={(e) => setShowRouterSeries(e.currentTarget.checked)}
                />
              ) : undefined
            }
          >
            <ProtectionTimelineChart
              timeline={timeline}
              showRouter={showRouterSeries}
              multiDay={windowPreset === '7d'}
              height={290}
            />
          </SectionCard>
        </Grid.Col>

        <Grid.Col span={{ base: 12, lg: 4 }}>
          <SectionCard title="Stopped by method" description="How Aegis stopped scrapers and attacks (excluding router drops).">
            <MethodsBreakdown methods={methods} onSelectMethod={drillEvents} />
          </SectionCard>
        </Grid.Col>
      </Grid>

      {(topPaths.length > 0 || (web.denied + web.challenged > 0 && config?.events?.record_requests === false)) && (
        <SectionCard
          title="Challenged & blocked paths"
          description="Paths where Aegis challenged or blocked requests. Likely human-impact stops float to the top; click any row to inspect."
          data-testid="top-paths-card"
          flush
        >
          {topPaths.length === 0 ? (
            <EmptyState
              title="Request paths are not being recorded"
              description="Turn on Record request details under Event history settings to see which paths are being challenged or blocked."
            />
          ) : (
            <div className="aegis-table-wrap">
              <Table highlightOnHover>
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>Path</Table.Th>
                    <Table.Th>Top reason</Table.Th>
                    <Table.Th w={96} ta="right">Allowed</Table.Th>
                    <Table.Th w={110} ta="right">Stopped</Table.Th>
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {topPaths.map((p) => {
                    const stopped = p.blocked + p.challenged;
                    const humanRisk = p.human_risk_hits ?? 0;
                    return (
                      <Table.Tr
                        key={p.path}
                        className="aegis-clickable-row"
                        data-testid="top-path-row"
                        onClick={() => drillEvents({ path: p.path, outcome: 'stopped' })}
                      >
                        <Table.Td>
                          <Group gap={6} wrap="nowrap">
                            <Code fw={600}>{p.path}</Code>
                            {humanRisk > 0 && (
                              <Tooltip
                                label={`${humanRisk.toLocaleString()} residential/browser stop(s) without hard bot proof — click to check for false positives.`}
                                withArrow
                              >
                                <Badge size="xs" variant="light" color="yellow" tt="none" data-testid="path-fp-badge">
                                  Check FP ({humanRisk.toLocaleString()})
                                </Badge>
                              </Tooltip>
                            )}
                          </Group>
                        </Table.Td>
                        <Table.Td>
                          {p.top_reason ? (
                            <Badge size="xs" variant="default" tt="none" ff="monospace">
                              {p.top_reason}
                            </Badge>
                          ) : (
                            <Text size="xs" c="dimmed">-</Text>
                          )}
                        </Table.Td>
                        <Table.Td ta="right">
                          <Text size="xs" c="dimmed" ff="monospace">
                            {p.allowed.toLocaleString()}
                          </Text>
                        </Table.Td>
                        <Table.Td ta="right">
                          <Tooltip label={`${p.challenged.toLocaleString()} challenged · ${p.blocked.toLocaleString()} blocked`} withArrow>
                            <Text size="xs" fw={600} ff="monospace">
                              {stopped.toLocaleString()}
                            </Text>
                          </Tooltip>
                        </Table.Td>
                      </Table.Tr>
                    );
                  })}
                </Table.Tbody>
              </Table>
            </div>
          )}
        </SectionCard>
      )}

      {/* Network Intelligence Row */}
      <Grid gutter="md">
        <Grid.Col span={{ base: 12, lg: 7 }}>
          <SectionCard
            title="Top offending networks (ASNs)"
            description="Networks generating the most blocks and challenges. Click any row to inspect events."
            flush
          >
            {topASNs.length === 0 ? (
              <EmptyState title="No network data in this window yet" />
            ) : (
              <div className="aegis-table-wrap">
                <Table highlightOnHover>
                  <Table.Thead>
                    <Table.Tr>
                      <Table.Th>Network</Table.Th>
                      <Table.Th w={110}>Type</Table.Th>
                      <Table.Th w={100} ta="right">Mitigated</Table.Th>
                      <Table.Th w={120}>Stop rate</Table.Th>
                    </Table.Tr>
                  </Table.Thead>
                  <Table.Tbody>
                    {topASNs.slice(0, 8).map((a) => {
                      const mitigated = a.blocked + a.challenged;
                      const rate = a.total > 0 ? Math.min(100, Math.round((mitigated / a.total) * 100)) : 0;
                      return (
                        <Table.Tr key={a.asn} className="aegis-clickable-row" onClick={() => drillEvents(`AS${a.asn}`)}>
                          <Table.Td>
                            <Group gap={6} wrap="nowrap">
                              <Code fw={600}>AS{a.asn}</Code>
                              <Text size="xs" truncate="end" maw={220} title={a.asn_org || ''}>
                                {a.asn_org || 'Unknown org'}
                              </Text>
                            </Group>
                          </Table.Td>
                          <Table.Td>
                            <Badge size="xs" variant="default">
                              {a.datacenter ? 'Datacenter' : 'Network'}
                            </Badge>
                          </Table.Td>
                          <Table.Td ta="right">
                            <Text size="xs" fw={600} ff="monospace">
                              {mitigated.toLocaleString()} / {a.total.toLocaleString()}
                            </Text>
                          </Table.Td>
                          <Table.Td>
                            <Group gap={6} wrap="nowrap">
                              <Progress value={rate} size={5} radius="xs" color={rate >= 80 ? 'red' : rate >= 40 ? 'yellow' : 'teal'} className="aegis-flex-fill" />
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
              </div>
            )}
          </SectionCard>
        </Grid.Col>

        <Grid.Col span={{ base: 12, lg: 5 }}>
          <Stack gap="md" className="aegis-full-height">
            <SectionCard title="Top offending countries" description="Click any country bar to filter matching events.">
              <TopCountriesChart countries={topCountries} onSelectCountry={(cc) => drillEvents(`country:${cc}`)} height={210} />
            </SectionCard>

            {router.firewall_drops > 0 && (
              <div className="aegis-stat-cell aegis-stat-cell--interactive" onClick={() => drillEvents('firewall.drop')}>
                <Group justify="space-between" align="center" wrap="nowrap">
                  <Group gap="sm" wrap="nowrap">
                    <IconRouter size={18} color="var(--mantine-color-dimmed)" />
                    <div>
                      <Text size="sm" fw={600}>Router perimeter (WAN drops)</Text>
                      <Text size="xs" c="dimmed">Tracked separately so port scans do not skew website stats.</Text>
                    </div>
                  </Group>
                  <Stack gap={0} align="flex-end" className="aegis-no-shrink">
                    <Text className="aegis-stat-value aegis-stat-value--sm">{router.firewall_drops.toLocaleString()}</Text>
                    <Text size="xs" c="dimmed">{router.unique_ips.toLocaleString()} scanner IPs</Text>
                  </Stack>
                </Group>
              </div>
            )}
          </Stack>
        </Grid.Col>
      </Grid>

      {(status?.unmatched?.requests ?? 0) > 0 && (
        <SectionCard
          title={`Unmatched hostnames (${status?.unmatched?.requests} requests)`}
          description="Requests for these domains had no matching route and returned 404. Click a domain to create a route."
        >
          <Group gap="xs">
            {status?.unmatched?.hosts.map((u) => (
              <Tooltip key={u.host} label={`Last seen ${formatAge(u.last_request_at)}. Click to add route.`} withArrow>
                <Badge
                  variant="light"
                  color="yellow"
                  leftSection={<IconPlus size={11} />}
                  className={plainHostname(u.host) ? 'aegis-clickable-row' : undefined}
                  onClick={() => plainHostname(u.host) && onAddSiteForHost(u.host)}
                >
                  {u.host || '(no host)'} · {u.requests}
                </Badge>
              </Tooltip>
            ))}
          </Group>
        </SectionCard>
      )}

      {siteActivity.length > 0 && (
        <SectionCard
          title={`Protected routes (${siteActivity.length})`}
          description="Click any route to edit its upstream, mode, or firewall settings."
          rightSection={
            <Button variant="subtle" size="xs" rightSection={<IconArrowRight size={14} />} onClick={() => onNavigate('sites')}>
              Manage routes
            </Button>
          }
        >
          <SimpleGrid cols={{ base: 1, sm: 2, md: 4 }} spacing="sm">
            {siteActivity.map((s) => {
              const catchAll = isCatchAllHosts(s.hosts);
              return (
                <div key={s.name} className="aegis-route-tile" onClick={() => onOpenSite(s.name)}>
                  <Group justify="space-between" wrap="nowrap" gap="xs" mb={4}>
                    <Text size="sm" fw={600} truncate="end">{s.name}</Text>
                    <Group gap={4} wrap="nowrap">
                      {catchAll && <Badge size="xs" variant="default">catch-all</Badge>}
                      <StatusBadge size="xs" tone={s.mode === 'shadow' ? 'watch' : 'enforce'}>
                        {s.mode === 'shadow' ? 'Watch only' : 'Enforce'}
                      </StatusBadge>
                    </Group>
                  </Group>
                  <Text size="xs" c="dimmed" truncate="end">
                    {s.hosts?.length ? s.hosts.join(', ') : '*'}
                  </Text>
                  <Text size="xs" c="dimmed" mt={4}>
                    {s.requests} req · {s.last_request_at ? formatAge(s.last_request_at) : 'none since start'}
                  </Text>
                </div>
              );
            })}
          </SimpleGrid>
        </SectionCard>
      )}

      <SectionCard
        title="Latest live activity"
        rightSection={
          <Button variant="subtle" size="xs" rightSection={<IconArrowRight size={14} />} onClick={() => onNavigate('events')}>
            Open events
          </Button>
        }
        flush
      >
        {recent.length === 0 ? (
          <EmptyState title="No events recorded yet" description="Send traffic through Aegis to see live decisions here." />
        ) : (
          <div className="aegis-table-wrap">
            <Table highlightOnHover>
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
                        <Text size="xs" ff="monospace">{ev.asn ? `AS${ev.asn}` : '-'}</Text>
                        {ev.asn_org && (
                          <Text size="xs" c="dimmed" truncate="end" maw={110} title={ev.asn_org}>
                            {ev.asn_org}
                          </Text>
                        )}
                        {ev.datacenter && <Badge size="xs" variant="default">DC</Badge>}
                        {ev.country && <Text size="xs" c="dimmed">{ev.country}</Text>}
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
                      <Text size="xs" fw={600}>{ev.score}</Text>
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
          </div>
        )}
      </SectionCard>
      </div>
  );
}
