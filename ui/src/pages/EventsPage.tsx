import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ActionIcon,
  Alert,
  Badge,
  Button,
  Card,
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
  Table,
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
} from '../api/client';
import {
  EventHistoryConfig,
  effectiveAllowedSamplePercent,
  isPersistentHistoryBackend,
} from '../api/configTypes';
import { EventCountsChart } from '../components/EventCountsChart';
import { PageHeader } from '../components/PageHeader';
import { trafficMeta } from '../utils/traffic';

interface Props {
  events: AegisEvent[];
  routeNames: string[];
  knownHosts: string[];
  catchAllRoutes: string[];
  historyConfig?: EventHistoryConfig;
  routeFilter: string;
  onRouteFilterChange: (route: string) => void;
  initialQuery?: string | null;
  onConsumeInitialQuery?: () => void;
  paused: boolean;
  onTogglePause: () => void;
  onClear: () => void;
  canWrite: boolean;
  onQuickBan: (ip: string) => void;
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

function formatEventTime(iso: string, showDate: boolean): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  if (showDate) {
    return d.toLocaleString(undefined, {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
    });
  }
  return d.toLocaleTimeString(undefined, {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  });
}

function reasonBadge(reason?: string, mode?: string): { color: string; label: string; detail: string } | null {
  if (!reason) return null;
  if (reason.startsWith('automation-observed:')) {
    return { color: 'yellow', label: 'auto (observed)', detail: reason.slice('automation-observed:'.length) };
  }
  if (reason.startsWith('automation:')) {
    return { color: 'red', label: 'auto (blocked)', detail: reason.slice('automation:'.length) };
  }
  if (reason.startsWith('waf:')) {
    return {
      color: mode === 'shadow' ? 'yellow' : 'red',
      label: mode === 'shadow' ? 'waf (observed)' : 'waf (blocked)',
      detail: reason.slice('waf:'.length),
    };
  }
  if (reason.startsWith('trap:')) {
    return { color: 'grape', label: 'trap', detail: reason.slice('trap:'.length) };
  }
  if (reason.startsWith('honeypot:')) {
    return { color: 'grape', label: 'honeypot', detail: reason.slice('honeypot:'.length).trim() };
  }
  return null;
}

function renderEventReason(reason?: string, mode?: string) {
  const tag = reasonBadge(reason, mode);
  if (tag) {
    const content = (
      <Group gap={6} wrap="wrap" maw={300}>
        <Badge size="xs" variant="light" color={tag.color} style={{ flexShrink: 0 }}>
          {tag.label}
        </Badge>
        <Text size="xs" c="dimmed" style={{ overflowWrap: 'anywhere' }}>
          {tag.detail || '-'}
        </Text>
      </Group>
    );
    return reason ? (
      <Tooltip label={reason} withArrow>
        <span>{content}</span>
      </Tooltip>
    ) : (
      content
    );
  }
  const text = (
    <Text size="xs" c="dimmed" truncate="end" maw={220}>
      {reason || '-'}
    </Text>
  );
  return reason ? (
    <Tooltip label={reason} withArrow>
      <span>{text}</span>
    </Tooltip>
  ) : (
    text
  );
}

export function EventsPage({
  events,
  routeNames,
  knownHosts,
  catchAllRoutes,
  historyConfig,
  routeFilter,
  onRouteFilterChange,
  initialQuery,
  onConsumeInitialQuery,
  paused,
  onTogglePause,
  onClear,
  canWrite,
  onQuickBan,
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

  useEffect(() => {
    if (!initialQuery) return;
    if (initialQuery === 'firewall.drop') {
      setKindFilters(['firewall.drop']);
      setQuery('');
    } else {
      setKindFilters([]);
      setQuery(initialQuery);
    }
    onConsumeInitialQuery?.();
  }, [initialQuery, onConsumeInitialQuery]);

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

    Promise.allSettled([
      api.queryEvents({ ...commonParams, limit: PAGE_SIZE }, controller.signal),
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
  }, [isLive, rangePreset, appliedCustom, hostFilter, kindFilters, refreshTick]);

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
      { value: 'all', label: 'All sites' },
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
        (q.length >= 3 && trafficMeta(ev.traffic ?? '').label.toLowerCase().includes(q)) ||
        (ev.ja4 ?? '').toLowerCase().includes(q) ||
        (ev.country ?? '').toLowerCase() === q ||
        (ev.asn ? `as${ev.asn}` : '').includes(q) ||
        (ev.asn_org ?? '').toLowerCase().includes(q) ||
        (q.length >= 4 && ev.kind.toLowerCase().includes(q))
      );
    });
  }, [sourceEvents, routeFilter, isLive, hostFilter, kindFilters, query]);

  const hasActiveFilters = Boolean(query.trim() || hostFilter || routeFilter !== 'all' || kindFilters.length > 0);
  const clearAllFilters = () => {
    setQuery('');
    setHostFilter(null);
    onRouteFilterChange('all');
    setKindFilters([]);
  };

  const showDateInTable = useMemo(() => {
    if (!isLive && rangePreset !== '1h') return true;
    const today = new Date().toDateString();
    return filtered.some((ev) => new Date(ev.timestamp).toDateString() !== today);
  }, [isLive, rangePreset, filtered]);

  const visibleRows = isLive ? filtered.slice(0, 200) : filtered;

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
        <Group gap="sm" wrap="wrap" align="center">
          <TextInput
            style={{ flex: 1, minWidth: 200 }}
            placeholder="Search IP, ASN, org, client type, datacenter, JA4, country, or reason..."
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
            <Table.ScrollContainer minWidth={960}>
              <Table striped highlightOnHover verticalSpacing="xs" horizontalSpacing="xs">
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>Time</Table.Th>
                    <Table.Th>Event</Table.Th>
                    <Table.Th>Domain</Table.Th>
                    <Table.Th>Client IP</Table.Th>
                    <Table.Th>ASN / Geo</Table.Th>
                    <Table.Th>Site</Table.Th>
                    <Table.Th>Action</Table.Th>
                    <Table.Th>Score</Table.Th>
                    <Table.Th>Reason</Table.Th>
                    <Table.Th w={60}>Ban</Table.Th>
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {visibleRows.map((ev, idx) => {
                    const isCatchAll = Boolean(ev.route && catchAllRoutes.includes(ev.route));
                    return (
                      <Table.Tr
                        key={ev._seq ?? `${eventDedupKey(ev)}-${idx}`}
                        style={{ cursor: 'pointer' }}
                        onClick={() => setSelectedEvent(ev)}
                      >
                        <Table.Td style={{ whiteSpace: 'nowrap' }}>
                          <Tooltip label={new Date(ev.timestamp).toLocaleString()} withArrow>
                            <Text size="xs" ff="monospace" c="dimmed">
                              {formatEventTime(ev.timestamp, showDateInTable)}
                            </Text>
                          </Tooltip>
                        </Table.Td>
                        <Table.Td>
                          <Badge size="xs" color={eventKindColor(ev.kind)} variant="light" style={{ minWidth: 'max-content' }}>
                            {ev.kind}
                          </Badge>
                        </Table.Td>
                        <Table.Td>
                          {ev.host ? <Code>{ev.host}</Code> : <Text size="xs" c="dimmed">-</Text>}
                          {ev.path && (
                            <Tooltip label={`${ev.method ?? ''} ${ev.path}`.trim()} withArrow>
                              <Text size="xs" c="dimmed" ff="monospace" truncate="end" maw={220}>
                                {ev.method ? `${ev.method} ` : ''}
                                {ev.path}
                              </Text>
                            </Tooltip>
                          )}
                        </Table.Td>
                        <Table.Td style={{ whiteSpace: 'nowrap' }}>
                          <Code>{ev.client_ip || '-'}</Code>
                        </Table.Td>
                        <Table.Td style={{ whiteSpace: 'nowrap' }}>
                          <Group gap={5} wrap="nowrap">
                            <Text size="xs" c="dimmed" ff="monospace">
                              {ev.asn ? `AS${ev.asn}` : '-'}
                            </Text>
                            {ev.asn_org && (
                              <Tooltip label={ev.asn_org} withArrow>
                                <Text size="xs" c="dimmed" truncate="end" maw={120}>
                                  {ev.asn_org}
                                </Text>
                              </Tooltip>
                            )}
                            {ev.datacenter && (
                              <Badge size="xs" variant="light" color="violet" style={{ flexShrink: 0 }}>
                                DC
                              </Badge>
                            )}
                            {ev.traffic && ev.traffic !== 'unknown' && (
                              <Tooltip label={trafficMeta(ev.traffic).tip} withArrow multiline w={240}>
                                <Badge size="xs" variant="light" color={trafficMeta(ev.traffic).color} style={{ flexShrink: 0 }}>
                                  {trafficMeta(ev.traffic).label}
                                </Badge>
                              </Tooltip>
                            )}
                            {ev.country && (
                              <Text size="xs" c="dimmed">
                                {ev.country}
                              </Text>
                            )}
                          </Group>
                        </Table.Td>
                        <Table.Td style={{ whiteSpace: 'nowrap' }}>
                          <Group gap={4} wrap="nowrap">
                            <Text size="xs">{ev.route || '-'}</Text>
                            {isCatchAll && (
                              <Badge size="xs" color="orange" variant="light" style={{ minWidth: 'max-content' }}>
                                catch-all
                              </Badge>
                            )}
                          </Group>
                        </Table.Td>
                        <Table.Td>
                          {ev.action ? (
                            <Badge size="xs" color={actionColor(ev.action)} variant="outline" style={{ minWidth: 'max-content' }}>
                              {ev.action}
                            </Badge>
                          ) : (
                            <Text size="xs" c="dimmed">-</Text>
                          )}
                          {ev.mode === 'shadow' && ev.kind === 'request.denied' && (
                            <Tooltip label="Watch only: this request was let through. It is also listed as allowed." withArrow>
                              <Badge size="xs" color="yellow" variant="light" ml={4} style={{ minWidth: 'max-content' }}>
                                watch only
                              </Badge>
                            </Tooltip>
                          )}
                        </Table.Td>
                        <Table.Td>
                          <Text size="xs" fw={600}>
                            {ev.score}
                          </Text>
                        </Table.Td>
                        <Table.Td>{renderEventReason(ev.reason, ev.mode)}</Table.Td>
                        <Table.Td onClick={(e) => e.stopPropagation()}>
                          {ev.client_ip && (
                            <Tooltip label={canWrite ? `Ban ${ev.client_ip} for 1h` : 'Read-only mode'} withArrow>
                              <span>
                                <ActionIcon
                                  size="sm"
                                  variant="subtle"
                                  color="red"
                                  disabled={!canWrite}
                                  onClick={() => onQuickBan(ev.client_ip!)}
                                  aria-label={`Ban ${ev.client_ip}`}
                                >
                                  <IconBan size={15} />
                                </ActionIcon>
                              </span>
                            </Tooltip>
                          )}
                        </Table.Td>
                      </Table.Tr>
                    );
                  })}
                </Table.Tbody>
              </Table>
            </Table.ScrollContainer>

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
                <div>
                  <Text size="xs" c="dimmed">Site</Text>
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
