import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Alert,
  Badge,
  Button,
  Card,
  Chip,
  Code,
  Divider,
  Drawer,
  Group,
  Loader,
  MultiSelect,
  Paper,
  SegmentedControl,
  Select,
  SimpleGrid,
  Stack,
  Text,
  TextInput,
  Tooltip,
} from '@mantine/core';
import {
  IconBan,
  IconBug,
  IconFilter,
  IconHistory,
  IconPlayerPause,
  IconPlayerPlay,
  IconPlus,
  IconRefresh,
  IconRoute,
  IconSearch,
  IconTrash,
  IconX,
} from '@tabler/icons-react';
import {
  AegisEvent,
  CANONICAL_EVENT_KINDS,
  EventCount,
  ExplainRequest,
  actionColor,
  api,
  eventKindColor,
  formatBytes,
} from '../api/client';
import { DataTable } from '../components/DataTable';
import { RuleActionsMenu } from '../components/RuleActionsMenu';
import type { RuleDraft } from '../utils/ruleBuilder';
import { OUTCOME_OPTIONS, OutcomeFilter, matchesOutcome } from '../utils/outcome';
import { parseUserAgent } from '../utils/userAgent';
import { EVENT_COLUMN_GROUPS, buildEventColumns, reasonBadge } from './eventsColumns';
import {
  EventHistoryConfig,
  effectiveAllowedSamplePercent,
  isPersistentHistoryBackend,
} from '../api/configTypes';
import { EventCountsChart } from '../components/EventCountsChart';
import { PageHeader } from '../components/PageHeader';
import { trafficMeta } from '../utils/traffic';

/** A filter the Overview cards open the Events page with. */
export interface EventsPreset {
  /** Open on this saved-history window instead of the live buffer. */
  range?: Exclude<RangePreset, 'live' | 'custom'>;
  query?: string;
  outcome?: OutcomeFilter;
  datacenter?: boolean;
}

interface Props {
  events: AegisEvent[];
  routeNames: string[];
  knownHosts: string[];
  catchAllRoutes: string[];
  historyConfig?: EventHistoryConfig;
  routeFilter: string;
  onRouteFilterChange: (route: string) => void;
  initialPreset?: EventsPreset | null;
  onConsumeInitialPreset?: () => void;
  paused: boolean;
  onTogglePause: () => void;
  onClear: () => void;
  canWrite: boolean;
  onQuickBan: (ip: string) => void;
  onRuleAction: (draft: RuleDraft, route?: string) => void;
  onTestRequest: (prefill: Partial<ExplainRequest>) => void;
  onOpenSite: (routeName: string) => void;
  onAddSiteForHost: (host: string) => void;
  onOpenHistorySettings?: () => void;
}

type RangePreset = 'live' | '1h' | '6h' | '24h' | '7d' | 'custom';

const PAGE_SIZE = 200;
const MAX_COUNTS_SPAN_MS = 31 * 24 * 60 * 60 * 1000;

const PRESET_MS: Record<Exclude<RangePreset, 'live' | 'custom'>, number> = {
  '1h': 60 * 60 * 1000,
  '6h': 6 * 60 * 60 * 1000,
  '24h': 24 * 60 * 60 * 1000,
  '7d': 7 * 24 * 60 * 60 * 1000,
};

const RANGE_OPTIONS: { value: RangePreset; label: string }[] = [
  { value: 'live', label: 'Live' },
  { value: '1h', label: '1h' },
  { value: '6h', label: '6h' },
  { value: '24h', label: '24h' },
  { value: '7d', label: '7d' },
  { value: 'custom', label: 'Custom' },
];

const EVENT_KIND_OPTIONS = CANONICAL_EVENT_KINDS.map((k) => ({ value: k, label: k }));

function toDatetimeLocal(date: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

function eventDedupKey(ev: AegisEvent): string {
  return `${ev.timestamp}|${ev.kind}|${ev.client_ip ?? ''}|${ev.route ?? ''}|${ev.host ?? ''}|${ev.method ?? ''}|${ev.path ?? ''}|${ev.score}`;
}

/** The recorded request details of an event on one line (empty when events.record_requests was off). */
function requestDetailsLine(ev: AegisEvent): string {
  const fetch = [ev.sec_fetch_site, ev.sec_fetch_mode].filter(Boolean).join('/');
  return [
    ev.http_proto,
    ev.accept_language ? `language ${ev.accept_language}` : undefined,
    fetch ? `fetch ${fetch}` : undefined,
    ev.mcp_method ? `MCP ${[ev.mcp_method, ev.mcp_tool].filter(Boolean).join(' ')}` : undefined,
    ev.request_bytes ? `${formatBytes(ev.request_bytes)} sent` : undefined,
    ev.tls_sni ? `SNI ${ev.tls_sni}` : undefined,
  ]
    .filter(Boolean)
    .join(' · ');
}

export function EventsPage({
  events,
  routeNames,
  knownHosts,
  catchAllRoutes,
  historyConfig,
  routeFilter,
  onRouteFilterChange,
  initialPreset,
  onConsumeInitialPreset,
  paused,
  onTogglePause,
  onClear,
  canWrite,
  onQuickBan,
  onRuleAction,
  onTestRequest,
  onOpenSite,
  onAddSiteForHost,
  onOpenHistorySettings,
}: Props) {
  const [rangePreset, setRangePreset] = useState<RangePreset>('live');
  const [customFrom, setCustomFrom] = useState<string>(() => toDatetimeLocal(new Date(Date.now() - PRESET_MS['24h'])));
  const [customTo, setCustomTo] = useState<string>(() => toDatetimeLocal(new Date()));
  const [customRangeError, setCustomRangeError] = useState<string | null>(null);
  const [appliedCustom, setAppliedCustom] = useState<{ since: string; until: string } | null>(null);

  const [hostFilter, setHostFilter] = useState<string | null>(null);
  const [kindFilters, setKindFilters] = useState<string[]>([]);
  const [query, setQuery] = useState('');
  const [selectedEvent, setSelectedEvent] = useState<AegisEvent | null>(null);

  const [outcomeFilter, setOutcomeFilter] = useState<OutcomeFilter>('all');
  const [datacenterOnly, setDatacenterOnly] = useState(false);

  useEffect(() => {
    if (!initialPreset) return;
    const { query: q, outcome, datacenter, range } = initialPreset;
    if (range) {
      setRangePreset(range);
      setCustomRangeError(null);
    }
    if (q === 'firewall.drop') {
      setKindFilters(['firewall.drop']);
      setQuery('');
    } else {
      setKindFilters([]);
      setQuery(q ?? '');
    }
    setOutcomeFilter(outcome ?? 'all');
    setDatacenterOnly(Boolean(datacenter));
    onConsumeInitialPreset?.();
  }, [initialPreset, onConsumeInitialPreset]);

  // History query state
  const [historyEvents, setHistoryEvents] = useState<AegisEvent[]>([]);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [historyError, setHistoryError] = useState<string | null>(null);
  const [loadingOlder, setLoadingOlder] = useState(false);
  const [hasMore, setHasMore] = useState(false);
  const [activeWindow, setActiveWindow] = useState<{ since: string; until: string }>(() => {
    const now = new Date();
    return { since: new Date(now.getTime() - PRESET_MS['1h']).toISOString(), until: now.toISOString() };
  });
  const [refreshTick, setRefreshTick] = useState(0);

  // Activity counts chart state (shared by both Live 1h and History ranges)
  const [counts, setCounts] = useState<EventCount[]>([]);
  const [countsWindow, setCountsWindow] = useState<{ since: string; until: string }>(() => {
    const now = new Date();
    return { since: new Date(now.getTime() - PRESET_MS['1h']).toISOString(), until: now.toISOString() };
  });
  const [countsLoading, setCountsLoading] = useState(false);
  const [countsError, setCountsError] = useState<string | null>(null);

  const isLive = rangePreset === 'live';

  // Fetch counts in Live mode (last 1h, refreshed every 15s unless paused)
  useEffect(() => {
    if (!isLive) return;
    let active = true;
    let controller = new AbortController();

    const loadLiveCounts = async () => {
      controller.abort();
      controller = new AbortController();
      const now = new Date();
      const since = new Date(now.getTime() - PRESET_MS['1h']).toISOString();
      const until = now.toISOString();
      setCountsLoading(true);
      try {
        const res = await api.getEventCounts(
          { since, until, host: hostFilter || undefined, kinds: kindFilters.length ? kindFilters : undefined },
          controller.signal,
        );
        if (!active) return;
        setCounts(res.counts ?? []);
        setCountsWindow({ since: res.since || since, until: res.until || until });
        setCountsError(null);
      } catch (err) {
        if (!active || (err instanceof DOMException && err.name === 'AbortError')) return;
        setCountsError(err instanceof Error ? err.message : 'Failed to load activity counts');
      } finally {
        if (active) setCountsLoading(false);
      }
    };

    void loadLiveCounts();
    if (paused) {
      return () => {
        active = false;
        controller.abort();
      };
    }

    const timer = window.setInterval(() => {
      void loadLiveCounts();
    }, 15_000);

    return () => {
      active = false;
      controller.abort();
      window.clearInterval(timer);
    };
  }, [isLive, paused, hostFilter, kindFilters, refreshTick]);

  // Fetch history events + counts in History mode
  useEffect(() => {
    if (isLive) return;

    let since: string;
    let until: string;
    if (rangePreset === 'custom') {
      if (!appliedCustom) return;
      since = appliedCustom.since;
      until = appliedCustom.until;
    } else {
      const now = new Date();
      until = now.toISOString();
      since = new Date(now.getTime() - PRESET_MS[rangePreset]).toISOString();
    }

    const controller = new AbortController();
    let active = true;

    setActiveWindow({ since, until });
    setHistoryLoading(true);
    setCountsLoading(true);
    setHistoryError(null);
    setCountsError(null);

    const commonParams = {
      since,
      until,
      host: hostFilter || undefined,
      kinds: kindFilters.length ? kindFilters : undefined,
    };
    const serverFilters = {
      outcome: outcomeFilter === 'all' ? undefined : outcomeFilter,
      datacenter: datacenterOnly || undefined,
    };

    Promise.allSettled([
      api.queryEvents({ ...commonParams, ...serverFilters, limit: PAGE_SIZE }, controller.signal),
      api.getEventCounts(commonParams, controller.signal),
    ]).then(([evRes, cntRes]) => {
      if (!active) return;

      if (evRes.status === 'fulfilled') {
        const list = (evRes.value.events ?? []).slice().reverse();
        setHistoryEvents(list);
        setHasMore(list.length >= PAGE_SIZE);
        setHistoryError(null);
      } else if (!(evRes.reason instanceof DOMException && evRes.reason.name === 'AbortError')) {
        setHistoryEvents([]);
        setHasMore(false);
        setHistoryError(evRes.reason instanceof Error ? evRes.reason.message : 'Failed to load event history');
      }

      if (cntRes.status === 'fulfilled') {
        setCounts(cntRes.value.counts ?? []);
        setCountsWindow({ since: cntRes.value.since || since, until: cntRes.value.until || until });
        setCountsError(null);
      } else if (!(cntRes.reason instanceof DOMException && cntRes.reason.name === 'AbortError')) {
        setCountsError(cntRes.reason instanceof Error ? cntRes.reason.message : 'Failed to load activity counts');
      }

      setHistoryLoading(false);
      setCountsLoading(false);
    });

    return () => {
      active = false;
      controller.abort();
    };
  }, [isLive, rangePreset, appliedCustom, hostFilter, kindFilters, outcomeFilter, datacenterOnly, refreshTick]);

  const handleRangeChange = (next: RangePreset) => {
    setRangePreset(next);
    setCustomRangeError(null);
    if (next === 'custom' && !appliedCustom) {
      const now = new Date();
      const from = new Date(now.getTime() - PRESET_MS['24h']);
      setCustomFrom(toDatetimeLocal(from));
      setCustomTo(toDatetimeLocal(now));
      setAppliedCustom({ since: from.toISOString(), until: now.toISOString() });
    }
  };

  const handleApplyCustom = () => {
    const fromDate = new Date(customFrom);
    const toDate = new Date(customTo);
    if (Number.isNaN(fromDate.getTime()) || Number.isNaN(toDate.getTime())) {
      setCustomRangeError('Choose both a start and end date/time.');
      return;
    }
    if (fromDate.getTime() >= toDate.getTime()) {
      setCustomRangeError('Start time must be earlier than end time.');
      return;
    }
    if (toDate.getTime() - fromDate.getTime() > MAX_COUNTS_SPAN_MS) {
      setCustomRangeError('Time range cannot exceed 31 days.');
      return;
    }
    setCustomRangeError(null);
    setAppliedCustom({ since: fromDate.toISOString(), until: toDate.toISOString() });
    setRefreshTick((t) => t + 1);
  };

  const handleSelectBucket = useCallback((startIso: string, endIso: string) => {
    setRangePreset('custom');
    setCustomFrom(toDatetimeLocal(new Date(startIso)));
    setCustomTo(toDatetimeLocal(new Date(endIso)));
    setCustomRangeError(null);
    setAppliedCustom({ since: startIso, until: endIso });
  }, []);

  const handleLoadOlder = async () => {
    if (loadingOlder || !hasMore || historyEvents.length === 0) return;
    const oldest = historyEvents[historyEvents.length - 1];
    if (!oldest?.timestamp) return;

    setLoadingOlder(true);
    setHistoryError(null);
    try {
      const res = await api.queryEvents({
        since: activeWindow.since,
        until: oldest.timestamp,
        host: hostFilter || undefined,
        kinds: kindFilters.length ? kindFilters : undefined,
        outcome: outcomeFilter === 'all' ? undefined : outcomeFilter,
        datacenter: datacenterOnly || undefined,
        limit: PAGE_SIZE,
      });
      const olderBatch = (res.events ?? []).slice().reverse();
      if (olderBatch.length === 0) {
        setHasMore(false);
        return;
      }
      setHistoryEvents((prev) => {
        const seen = new Set(prev.map(eventDedupKey));
        const merged = [...prev];
        for (const ev of olderBatch) {
          const key = eventDedupKey(ev);
          if (!seen.has(key)) {
            seen.add(key);
            merged.push(ev);
          }
        }
        return merged;
      });
      setHasMore(olderBatch.length >= PAGE_SIZE);
    } catch (err) {
      setHistoryError(err instanceof Error ? err.message : 'Failed to load older events');
    } finally {
      setLoadingOlder(false);
    }
  };

  const sourceEvents = isLive ? events : historyEvents;

  const siteOptions = useMemo(() => {
    const names = new Set(routeNames);
    for (const ev of sourceEvents) {
      if (ev.route) names.add(ev.route);
    }
    return [
      { value: 'all', label: 'All routes' },
      ...Array.from(names)
        .sort()
        .map((n) => ({ value: n, label: n })),
    ];
  }, [routeNames, sourceEvents]);

  const domainOptions = useMemo(() => {
    const map = new Map<string, string>();
    const addHost = (h?: string) => {
      const trimmed = (h ?? '').trim();
      if (!trimmed || trimmed === '*') return;
      const lower = trimmed.toLowerCase();
      if (!map.has(lower)) map.set(lower, trimmed);
    };
    for (const h of knownHosts) addHost(h);
    for (const c of counts) addHost(c.host);
    for (const ev of sourceEvents) addHost(ev.host);
    if (hostFilter) addHost(hostFilter);
    return Array.from(map.values())
      .sort((a, b) => a.localeCompare(b))
      .map((h) => ({ value: h, label: h }));
  }, [knownHosts, counts, sourceEvents, hostFilter]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    const targetHost = hostFilter?.toLowerCase() ?? null;
    const kindSet = kindFilters.length > 0 ? new Set(kindFilters) : null;

    return sourceEvents.filter((ev) => {
      if (routeFilter !== 'all' && ev.route !== routeFilter) return false;
      if (isLive && targetHost && (ev.host ?? '').toLowerCase() !== targetHost) return false;
      if (isLive && kindSet && !kindSet.has(ev.kind)) return false;
      if (isLive && datacenterOnly && !ev.datacenter) return false;
      if (isLive && !matchesOutcome(ev, outcomeFilter)) return false;
      if (!q) return true;
      if (q.startsWith('country:')) {
        const want = q.slice('country:'.length).trim();
        return want !== '' && (ev.country ?? '').toLowerCase() === want;
      }
      if (q === 'datacenter' || (q.length >= 4 && 'datacenter'.startsWith(q))) {
        if (ev.datacenter) return true;
      }
      return (
        (ev.host ?? '').toLowerCase().includes(q) ||
        (ev.client_ip ?? '').toLowerCase().includes(q) ||
        (ev.route ?? '').toLowerCase().includes(q) ||
        (ev.reason ?? '').toLowerCase().includes(q) ||
        (ev.path ?? '').toLowerCase().includes(q) ||
        (q.length >= 3 && ((ev.content_type ?? '').toLowerCase().includes(q) || (ev.user_agent ?? '').toLowerCase().includes(q) || (ev.referer ?? '').toLowerCase().includes(q))) ||
        (q.length >= 3 && trafficMeta(ev.traffic ?? '').label.toLowerCase().includes(q)) ||
        (q.length >= 3 && `${parseUserAgent(ev.user_agent).browser} ${parseUserAgent(ev.user_agent).platform}`.toLowerCase().includes(q)) ||
        (ev.ja4 ?? '').toLowerCase().includes(q) ||
        (ev.country ?? '').toLowerCase() === q ||
        (ev.asn ? `as${ev.asn}` : '').includes(q) ||
        (ev.asn_org ?? '').toLowerCase().includes(q) ||
        (q.length >= 4 && ev.kind.toLowerCase().includes(q))
      );
    });
  }, [sourceEvents, routeFilter, isLive, hostFilter, kindFilters, datacenterOnly, outcomeFilter, query]);

  const hasActiveFilters = Boolean(query.trim() || hostFilter || routeFilter !== 'all' || kindFilters.length > 0 || outcomeFilter !== 'all' || datacenterOnly);
  const clearAllFilters = () => {
    setQuery('');
    setHostFilter(null);
    onRouteFilterChange('all');
    setKindFilters([]);
    setOutcomeFilter('all');
    setDatacenterOnly(false);
  };

  const showDateInTable = useMemo(() => {
    if (!isLive && rangePreset !== '1h') return true;
    const today = new Date().toDateString();
    return filtered.some((ev) => new Date(ev.timestamp).toDateString() !== today);
  }, [isLive, rangePreset, filtered]);

  const visibleRows = isLive ? filtered.slice(0, 200) : filtered;
  const columns = useMemo(
    () => buildEventColumns({ showDate: showDateInTable, catchAllRoutes, canWrite, onQuickBan, onRule: onRuleAction }),
    [showDateInTable, catchAllRoutes, canWrite, onQuickBan, onRuleAction],
  );

  return (
    <Stack gap="md">
      <PageHeader
        title="Events"
        description={
          isLive
            ? `Real-time stream of Aegis decisions (${filtered.length} shown). Click any row to inspect details.`
            : `Saved event history (${filtered.length} matching of ${historyEvents.length} loaded). Click any row to inspect details.`
        }
        rightSection={
          <Group gap="xs" wrap="wrap">
            <SegmentedControl
              size="xs"
              value={rangePreset}
              onChange={(v) => handleRangeChange(v as RangePreset)}
              data={RANGE_OPTIONS}
            />
            {isLive ? (
              <>
                <Button
                  variant={paused ? 'filled' : 'light'}
                  color={paused ? 'teal' : 'yellow'}
                  size="xs"
                  leftSection={paused ? <IconPlayerPlay size={14} /> : <IconPlayerPause size={14} />}
                  onClick={onTogglePause}
                >
                  {paused ? 'Resume' : 'Pause'}
                </Button>
                <Button variant="subtle" color="gray" size="xs" leftSection={<IconTrash size={14} />} onClick={onClear}>
                  Clear
                </Button>
              </>
            ) : (
              <Button
                variant="light"
                size="xs"
                leftSection={<IconRefresh size={14} />}
                loading={historyLoading}
                onClick={() => setRefreshTick((t) => t + 1)}
              >
                Refresh
              </Button>
            )}
          </Group>
        }
      />

      {rangePreset === 'custom' && (
        <Card withBorder padding="sm">
          <Stack gap="xs">
            <Group gap="sm" align="flex-end" wrap="wrap">
              <TextInput
                label="From"
                type="datetime-local"
                size="xs"
                value={customFrom}
                onChange={(e) => setCustomFrom(e.currentTarget.value)}
                w={210}
              />
              <TextInput
                label="To"
                type="datetime-local"
                size="xs"
                value={customTo}
                onChange={(e) => setCustomTo(e.currentTarget.value)}
                w={210}
              />
              <Button size="xs" leftSection={<IconHistory size={14} />} onClick={handleApplyCustom}>
                Apply range
              </Button>
              <Text size="xs" c="dimmed">
                Up to 31 days per query. Click any bar below to zoom into a narrower window.
              </Text>
            </Group>
            {customRangeError && (
              <Text size="xs" c="red">
                {customRangeError}
              </Text>
            )}
          </Stack>
        </Card>
      )}

      <EventCountsChart
        counts={counts}
        since={countsWindow.since}
        until={countsWindow.until}
        loading={countsLoading}
        error={countsError}
        historyConfig={historyConfig}
        onSelectBucket={handleSelectBucket}
        onOpenHistorySettings={onOpenHistorySettings}
      />

      <Card withBorder padding="sm">
        <Group gap="sm" wrap="wrap" align="center" mb="xs">
          <SegmentedControl
            size="xs"
            aria-label="Outcome"
            value={outcomeFilter}
            onChange={(v) => setOutcomeFilter(v as OutcomeFilter)}
            data={OUTCOME_OPTIONS.map((o) => ({ value: o.value, label: o.label }))}
          />
          <Chip size="xs" variant="light" checked={datacenterOnly} onChange={setDatacenterOnly} color="violet">
            Datacenter only
          </Chip>
          <Text size="xs" c="dimmed">
            {OUTCOME_OPTIONS.find((o) => o.value === outcomeFilter)?.tip}
          </Text>
        </Group>
        <Group gap="sm" wrap="wrap" align="center">
          <TextInput
            style={{ flex: 1, minWidth: 200 }}
            placeholder="Search IP, ASN, org, client type, User-Agent, datacenter, JA4, country, or reason..."
            leftSection={<IconSearch size={16} />}
            value={query}
            onChange={(e) => setQuery(e.currentTarget.value)}
          />
          <Select
            placeholder="All domains"
            data={domainOptions}
            value={hostFilter}
            onChange={(v) => setHostFilter(v)}
            searchable
            clearable
            w={200}
            nothingFoundMessage="No matching domain"
          />
          <Select
            data={siteOptions}
            value={routeFilter}
            allowDeselect={false}
            onChange={(v) => onRouteFilterChange(v ?? 'all')}
            w={160}
          />
          <MultiSelect
            placeholder="All event kinds"
            data={EVENT_KIND_OPTIONS}
            value={kindFilters}
            onChange={setKindFilters}
            clearable
            searchable
            maxDropdownHeight={260}
            w={240}
          />
          {hasActiveFilters && (
            <Button
              variant="subtle"
              color="gray"
              size="xs"
              leftSection={<IconX size={14} />}
              onClick={clearAllFilters}
            >
              Reset
            </Button>
          )}
        </Group>
      </Card>

      {historyError && !isLive && (
        <Alert color="red" variant="light" title="Could not load event history">
          {historyError}
        </Alert>
      )}

      <Card withBorder padding="md">
        {historyLoading && !isLive && historyEvents.length === 0 ? (
          <Group gap="xs" py="md" justify="center">
            <Loader size="sm" />
            <Text size="sm" c="dimmed">
              Loading event history...
            </Text>
          </Group>
        ) : visibleRows.length === 0 ? (
          <Text size="sm" c="dimmed">
            {isLive
              ? 'No matching events in the live buffer. Switch to a time range (1h, 24h, 7d) to search saved history.'
              : 'No matching events found in this time range.'}
          </Text>
        ) : (
          <Stack gap="sm">
            <DataTable
              id="events"
              data={visibleRows}
              columns={columns}
              getRowId={(ev) => String(ev._seq ?? eventDedupKey(ev))}
              onRowClick={setSelectedEvent}
              groupOrder={EVENT_COLUMN_GROUPS}
              height="clamp(480px, calc(100vh - 340px), 780px)"
            />

            {!isLive && (
              <Group justify="space-between" align="center" pt="xs">
                <Text size="xs" c="dimmed">
                  Showing {visibleRows.length}
                  {visibleRows.length !== historyEvents.length ? ` matching of ${historyEvents.length}` : ''} loaded events
                  {isPersistentHistoryBackend(historyConfig?.backend) &&
                  effectiveAllowedSamplePercent(historyConfig) < 100 &&
                  (kindFilters.length === 0 || kindFilters.includes('request.allowed'))
                    ? ` (allowed visits sampled at ${effectiveAllowedSamplePercent(historyConfig)}%; timeline totals are exact)`
                    : ''}
                </Text>
                {hasMore ? (
                  <Button
                    size="xs"
                    variant="light"
                    leftSection={<IconHistory size={14} />}
                    loading={loadingOlder}
                    onClick={() => void handleLoadOlder()}
                  >
                    Load older events
                  </Button>
                ) : (
                  <Text size="xs" c="dimmed">
                    End of matching events in this range
                  </Text>
                )}
              </Group>
            )}
          </Stack>
        )}
      </Card>

      <Drawer
        opened={Boolean(selectedEvent)}
        onClose={() => setSelectedEvent(null)}
        position="right"
        size="md"
        title={
          selectedEvent ? (
            <Group gap="xs">
              <Badge color={eventKindColor(selectedEvent.kind)} variant="light">
                {selectedEvent.kind}
              </Badge>
              {selectedEvent.action && (
                <Badge color={actionColor(selectedEvent.action)} variant="outline">
                  {selectedEvent.action}
                </Badge>
              )}
            </Group>
          ) : (
            'Event details'
          )
        }
      >
        {selectedEvent && (
          <Stack gap="md">
            <Paper withBorder p="sm" radius="md">
              <SimpleGrid cols={2} spacing="xs">
                <div>
                  <Text size="xs" c="dimmed">Timestamp</Text>
                  <Text size="xs" ff="monospace">{new Date(selectedEvent.timestamp).toLocaleString()}</Text>
                </div>
                <div>
                  <Text size="xs" c="dimmed">Score</Text>
                  <Text size="sm" fw={700}>{selectedEvent.score}</Text>
                </div>
                <div>
                  <Text size="xs" c="dimmed">Domain</Text>
                  <Code>{selectedEvent.host || '-'}</Code>
                </div>
                {selectedEvent.path && (
                  <div style={{ gridColumn: '1 / -1' }}>
                    <Text size="xs" c="dimmed">Request</Text>
                    <Code style={{ overflowWrap: 'anywhere' }}>
                      {selectedEvent.method ? `${selectedEvent.method} ` : ''}
                      {selectedEvent.path}
                    </Code>
                  </div>
                )}
                {selectedEvent.user_agent && (
                  <div style={{ gridColumn: '1 / -1' }}>
                    <Text size="xs" c="dimmed">User-Agent</Text>
                    <Code style={{ overflowWrap: 'anywhere' }}>{selectedEvent.user_agent}</Code>
                  </div>
                )}
                {selectedEvent.status_code ? (
                  <div style={{ gridColumn: '1 / -1' }}>
                    <Text size="xs" c="dimmed">Response</Text>
                    <Code style={{ overflowWrap: 'anywhere' }}>
                      {[
                        String(selectedEvent.status_code),
                        selectedEvent.content_type,
                        selectedEvent.response_bytes ? formatBytes(selectedEvent.response_bytes) : undefined,
                        selectedEvent.latency_ms !== undefined ? `${selectedEvent.latency_ms} ms to first byte` : undefined,
                      ]
                        .filter(Boolean)
                        .join(' · ')}
                    </Code>
                  </div>
                ) : null}
                {selectedEvent.referer && (
                  <div style={{ gridColumn: '1 / -1' }}>
                    <Text size="xs" c="dimmed">Referer</Text>
                    <Code style={{ overflowWrap: 'anywhere' }}>{selectedEvent.referer}</Code>
                  </div>
                )}
                {(selectedEvent.profile || selectedEvent.protocol || selectedEvent.verified || selectedEvent.pass_tier) && (
                  <div style={{ gridColumn: '1 / -1' }}>
                    <Text size="xs" c="dimmed">Judged as</Text>
                    <Code style={{ overflowWrap: 'anywhere' }}>
                      {[
                        selectedEvent.profile ? `profile ${selectedEvent.profile}` : undefined,
                        selectedEvent.protocol,
                        selectedEvent.verified ? `verified${selectedEvent.verified_caller ? ` (${selectedEvent.verified_caller})` : ''}` : undefined,
                        selectedEvent.pass_tier ? `pass cookie cleared ${selectedEvent.pass_tier}` : undefined,
                      ]
                        .filter(Boolean)
                        .join(' · ')}
                    </Code>
                  </div>
                )}
                {selectedEvent.tags && selectedEvent.tags.length > 0 && (
                  <div style={{ gridColumn: '1 / -1' }}>
                    <Text size="xs" c="dimmed">Signals that fired</Text>
                    <Group gap={4} mt={2}>
                      {selectedEvent.tags.map((t) => (
                        <Badge key={t} size="xs" variant="light" color="gray" tt="none">
                          {t}
                        </Badge>
                      ))}
                    </Group>
                  </div>
                )}
                {requestDetailsLine(selectedEvent) && (
                  <div style={{ gridColumn: '1 / -1' }}>
                    <Text size="xs" c="dimmed">Request details</Text>
                    <Code style={{ overflowWrap: 'anywhere' }}>{requestDetailsLine(selectedEvent)}</Code>
                  </div>
                )}
                <div>
                  <Text size="xs" c="dimmed">Route</Text>
                  <Group gap={4}>
                    <Text size="xs">{selectedEvent.route || '-'}</Text>
                    {selectedEvent.route && catchAllRoutes.includes(selectedEvent.route) && (
                      <Badge size="xs" color="orange" variant="light">
                        catch-all
                      </Badge>
                    )}
                  </Group>
                </div>
                <div>
                  <Text size="xs" c="dimmed">Mode</Text>
                  <Text size="xs">{selectedEvent.mode === 'shadow' ? 'watch only' : selectedEvent.mode || '-'}</Text>
                </div>
              </SimpleGrid>
            </Paper>

            <Stack gap="xs">
              <Text size="xs" fw={600} c="dimmed" tt="uppercase">
                Visitor
              </Text>
              <Paper withBorder p="sm" radius="md">
                <Stack gap="xs">
                  <Group justify="space-between">
                    <Text size="xs" c="dimmed">Client IP</Text>
                    <Code>{selectedEvent.client_ip || '-'}</Code>
                  </Group>
                  <Group justify="space-between">
                    <Text size="xs" c="dimmed">Subnet prefix</Text>
                    <Code>{selectedEvent.prefix || '-'}</Code>
                  </Group>
                  <Group justify="space-between">
                    <Text size="xs" c="dimmed">ASN</Text>
                    <Code>{selectedEvent.asn ? `AS${selectedEvent.asn}` : '-'}</Code>
                  </Group>
                  {selectedEvent.asn_org && (
                    <Group justify="space-between" wrap="nowrap" gap="sm">
                      <Text size="xs" c="dimmed">Network org</Text>
                      <Text size="xs" fw={500} ta="right">{selectedEvent.asn_org}</Text>
                    </Group>
                  )}
                  {selectedEvent.traffic && (
                    <Group justify="space-between">
                      <Text size="xs" c="dimmed">Client type</Text>
                      <Badge size="xs" variant="light" color={trafficMeta(selectedEvent.traffic).color}>
                        {trafficMeta(selectedEvent.traffic).label}
                      </Badge>
                    </Group>
                  )}
                  <Group justify="space-between">
                    <Text size="xs" c="dimmed">Network type</Text>
                    {selectedEvent.datacenter ? (
                      <Badge size="xs" variant="light" color="violet">
                        Datacenter / cloud
                      </Badge>
                    ) : (
                      <Text size="xs" c="dimmed">Standard / unknown</Text>
                    )}
                  </Group>
                  <Group justify="space-between">
                    <Text size="xs" c="dimmed">Country</Text>
                    <Code>{selectedEvent.country || '-'}</Code>
                  </Group>
                  <Group justify="space-between" wrap="nowrap" gap="sm">
                    <Text size="xs" c="dimmed">JA4</Text>
                    <Code style={{ wordBreak: 'break-all' }}>{selectedEvent.ja4 || '-'}</Code>
                  </Group>
                  {selectedEvent.token_id && (
                    <Group justify="space-between" wrap="nowrap" gap="sm">
                      <Text size="xs" c="dimmed">Token ID</Text>
                      <Code style={{ wordBreak: 'break-all' }}>{selectedEvent.token_id}</Code>
                    </Group>
                  )}
                </Stack>
              </Paper>
            </Stack>

            {selectedEvent.reason && (
              <Stack gap="xs">
                <Group gap="xs" align="center">
                  <Text size="xs" fw={600} c="dimmed" tt="uppercase">
                    Decision reason
                  </Text>
                  {(() => {
                    const tag = reasonBadge(selectedEvent.reason, selectedEvent.mode);
                    return tag ? (
                      <Badge size="xs" variant="light" color={tag.color}>
                        {tag.label}
                      </Badge>
                    ) : null;
                  })()}
                </Group>
                <Code block>{selectedEvent.reason}</Code>
              </Stack>
            )}

            <Divider />

            <Group gap="xs" wrap="wrap">
              {selectedEvent.host && (
                <Button
                  size="xs"
                  variant="default"
                  leftSection={<IconFilter size={14} />}
                  onClick={() => {
                    setHostFilter(selectedEvent.host!);
                    setSelectedEvent(null);
                  }}
                >
                  Filter by {selectedEvent.host}
                </Button>
              )}
              {selectedEvent.client_ip && (
                <Button
                  size="xs"
                  variant="light"
                  leftSection={<IconBug size={14} />}
                  onClick={() => {
                    onTestRequest({
                      client_ip: selectedEvent.client_ip,
                      host: selectedEvent.host,
                      route: selectedEvent.route,
                      asn: selectedEvent.asn,
                      country: selectedEvent.country,
                      ja4: selectedEvent.ja4,
                    });
                    setSelectedEvent(null);
                  }}
                >
                  Test in simulator
                </Button>
              )}
              <RuleActionsMenu
                asButton
                asn={selectedEvent.asn}
                userAgent={selectedEvent.user_agent}
                path={selectedEvent.path}
                disabled={!canWrite}
                onRule={(d) => {
                  const route = selectedEvent.route;
                  setSelectedEvent(null);
                  onRuleAction(d, route);
                }}
              />
              {selectedEvent.host && selectedEvent.route && catchAllRoutes.includes(selectedEvent.route) && (
                <Button
                  size="xs"
                  color="orange"
                  variant="light"
                  leftSection={<IconPlus size={14} />}
                  onClick={() => {
                    const h = selectedEvent.host!;
                    setSelectedEvent(null);
                    onAddSiteForHost(h);
                  }}
                >
                  Add site for {selectedEvent.host}
                </Button>
              )}
              {selectedEvent.route && (
                <Button
                  size="xs"
                  variant="default"
                  leftSection={<IconRoute size={14} />}
                  onClick={() => {
                    const r = selectedEvent.route!;
                    setSelectedEvent(null);
                    onOpenSite(r);
                  }}
                >
                  Open site
                </Button>
              )}
              {selectedEvent.client_ip && (
                <Tooltip label={canWrite ? 'Add a 1-hour IP ban' : 'Read-only mode'} withArrow>
                  <span>
                    <Button
                      size="xs"
                      color="red"
                      variant="light"
                      disabled={!canWrite}
                      leftSection={<IconBan size={14} />}
                      onClick={() => {
                        onQuickBan(selectedEvent.client_ip!);
                        setSelectedEvent(null);
                      }}
                    >
                      Ban IP (1h)
                    </Button>
                  </span>
                </Tooltip>
              )}
            </Group>
          </Stack>
        )}
      </Drawer>
    </Stack>
  );
}
