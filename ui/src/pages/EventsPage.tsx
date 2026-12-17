import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ActionIcon,
  Alert,
  Badge,
  Button,
  Chip,
  Code,
  Divider,
  Drawer,
  Group,
  Loader,
  MultiSelect,
  SegmentedControl,
  Select,
  Stack,
  Text,
  TextInput,
  Tooltip,
} from '@mantine/core';
import {
  IconBan,
  IconBug,
  IconDownload,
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
import { DecisionRequest, RowContextMenu, RuleActionsMenu } from '../components/RuleActionsMenu';
import { eventSubject, type ThrottleTarget } from '../utils/ruleActions';
import type { RuleDraft } from '../utils/ruleBuilder';
import { OUTCOME_OPTIONS, OutcomeFilter, matchesOutcome } from '../utils/outcome';
import { ipInFilter, parseIPOrCIDR } from '../utils/ipFilter';
import { parsePathQuery, pathMatchesFilter } from '../utils/pathFilter';
import { parseUserAgent } from '../utils/userAgent';
import { EVENT_COLUMN_GROUPS, buildEventColumns, reasonBadge } from './eventsColumns';
import {
  EventHistoryConfig,
  effectiveAllowedSamplePercent,
  isPersistentHistoryBackend,
} from '../api/configTypes';
import { EventCountsChart } from '../components/EventCountsChart';
import { PageHeader } from '../components/PageHeader';
import { EmptyState, GroupHeading, KeyValueList, SectionCard, StatusBadge } from '../components/ui';
import { trafficMeta } from '../utils/traffic';
import { EventRow, EventsView, eventRowGroup, groupByEntity, isRoutineAllow } from '../utils/eventGroups';
import { useLocalStorage } from '@mantine/hooks';

/** A filter the Overview cards open the Events page with. */
export interface EventsPreset {
  /** Open on this saved-history window instead of the live buffer. */
  range?: Exclude<RangePreset, 'live' | 'custom'>;
  query?: string;
  outcome?: OutcomeFilter;
  datacenter?: boolean;
  /** Filter to events carrying a signal tag with this prefix (e.g. "behavior:"). */
  tag?: string;
  /** Filter to events matching this client IP or CIDR prefix (e.g. "2600:6c67:80::/56"). */
  ip?: string;
  /** Filter to events whose HTTP header-shape fingerprint starts with this prefix. */
  headerFP?: string;
  /** Filter to one entity (crawler:applebot, visitor:203.0.113.9, ...). */
  entity?: string;
  /** Filter to events matching this request path or prefix (e.g. "/sign-in" or "/fare-trends/*"). */
  path?: string;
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
  onQuickBan: (key: string, ttl?: string, scope?: 'ip' | 'prefix') => void;
  onDecide: (d: DecisionRequest) => void;
  onRuleAction: (draft: RuleDraft, route?: string) => void;
  onThrottle?: (target: ThrottleTarget) => void;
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

function csvCell(v: unknown): string {
  const s = v == null ? '' : String(v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function downloadEventsCSV(rows: AegisEvent[]) {
  const headers = ['timestamp', 'kind', 'action', 'mode', 'host', 'route', 'method', 'path', 'status_code', 'client_ip', 'asn', 'asn_org', 'country', 'datacenter', 'traffic', 'header_fp', 'score', 'reason', 'tags', 'user_agent'];
  const lines = [
    headers.join(','),
    ...rows.map((e) =>
      [
        e.timestamp,
        e.kind,
        e.action ?? '',
        e.mode ?? '',
        e.host ?? '',
        e.route ?? '',
        e.method ?? '',
        e.path ?? '',
        e.status_code ?? '',
        e.client_ip ?? '',
        e.asn ?? '',
        e.asn_org ?? '',
        e.country ?? '',
        e.datacenter ? 'true' : 'false',
        e.traffic ?? '',
        e.header_fp ?? '',
        e.score,
        e.reason ?? '',
        (e.tags ?? []).join(' '),
        e.user_agent ?? '',
      ]
        .map(csvCell)
        .join(','),
    ),
  ];
  const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `aegis-events-${new Date().toISOString().replace(/[:.]/g, '-')}.csv`;
  a.click();
  URL.revokeObjectURL(url);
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
  onDecide,
  onRuleAction,
  onThrottle,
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
  const [ctxMenu, setCtxMenu] = useState<{ x: number; y: number; event: AegisEvent } | null>(null);

  const [outcomeFilter, setOutcomeFilter] = useState<OutcomeFilter>('all');
  const [datacenterOnly, setDatacenterOnly] = useState(false);
  const [tagFilter, setTagFilter] = useState('');
  const [ipFilter, setIpFilter] = useState('');
  const [headerFPFilter, setHeaderFPFilter] = useState('');
  const [entityFilter, setEntityFilter] = useState('');
  const [pathFilter, setPathFilter] = useState('');
  const [view, setView] = useLocalStorage<EventsView>({ key: 'aegis.events.view', defaultValue: 'flat' });
  const [hideRoutine, setHideRoutine] = useLocalStorage<boolean>({ key: 'aegis.events.hide-allow-rules', defaultValue: false });
  const [expanded, setExpanded] = useState<ReadonlySet<string>>(() => new Set());
  const toggleGroup = (key: string) =>
    setExpanded((cur) => {
      const next = new Set(cur);
      if (!next.delete(key)) next.add(key);
      return next;
    });

  const queryIP = useMemo(() => parseIPOrCIDR(query) ?? '', [query]);
  const [debouncedQueryIP, setDebouncedQueryIP] = useState('');
  useEffect(() => {
    const timer = window.setTimeout(() => setDebouncedQueryIP(queryIP), 250);
    return () => window.clearTimeout(timer);
  }, [queryIP]);
  const effectiveIPFilter = ipFilter.trim() || debouncedQueryIP;

  const queryPath = useMemo(() => (queryIP ? '' : parsePathQuery(query) ?? ''), [query, queryIP]);
  const [debouncedQueryPath, setDebouncedQueryPath] = useState('');
  useEffect(() => {
    const timer = window.setTimeout(() => setDebouncedQueryPath(queryPath), 250);
    return () => window.clearTimeout(timer);
  }, [queryPath]);
  const effectivePathFilter = pathFilter.trim() || debouncedQueryPath;

  useEffect(() => {
    if (!initialPreset) return;
    const { query: q, outcome, datacenter, range, tag, ip, headerFP, entity, path } = initialPreset;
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
    setTagFilter(tag ?? '');
    setIpFilter(ip ?? '');
    setHeaderFPFilter(headerFP ?? '');
    setEntityFilter(entity ?? '');
    setPathFilter(path ?? '');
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
      tag: tagFilter || undefined,
      ip: effectiveIPFilter || undefined,
      header_fp: headerFPFilter || undefined,
      entity: entityFilter || undefined,
      path: effectivePathFilter || undefined,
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
  }, [isLive, rangePreset, appliedCustom, hostFilter, kindFilters, outcomeFilter, datacenterOnly, tagFilter, effectiveIPFilter, headerFPFilter, entityFilter, effectivePathFilter, refreshTick]);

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
        tag: tagFilter || undefined,
        ip: effectiveIPFilter || undefined,
        header_fp: headerFPFilter || undefined,
        entity: entityFilter || undefined,
        path: effectivePathFilter || undefined,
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
    const targetTag = tagFilter.trim().toLowerCase();
    const targetIP = ipFilter.trim();
    const targetFP = headerFPFilter.trim().toLowerCase();
    const targetPath = pathFilter.trim();
    const kindSet = kindFilters.length > 0 ? new Set(kindFilters) : null;

    return sourceEvents.filter((ev) => {
      if (routeFilter !== 'all' && ev.route !== routeFilter) return false;
      if (isLive && targetHost && (ev.host ?? '').toLowerCase() !== targetHost) return false;
      if (isLive && kindSet && !kindSet.has(ev.kind)) return false;
      if (isLive && datacenterOnly && !ev.datacenter) return false;
      if (isLive && !matchesOutcome(ev, outcomeFilter)) return false;
      if (isLive && targetTag && !(ev.tags ?? []).some((t) => t.toLowerCase().startsWith(targetTag))) return false;
      if (isLive && targetIP && !ipInFilter(ev.client_ip, targetIP)) return false;
      if (isLive && targetFP && !(ev.header_fp ?? '').toLowerCase().startsWith(targetFP)) return false;
      if (isLive && entityFilter && ev.entity_id !== entityFilter) return false;
      if (isLive && targetPath && !pathMatchesFilter(ev.path, targetPath)) return false;
      if (hideRoutine && isRoutineAllow(ev)) return false;
      if (!q) return true;
      if (queryIP) {
        // In History mode, once debouncedQueryIP matches queryIP (and no separate ipFilter overrides it),
        // the server already ran ?ip= across the full window; still verify CIDR in Live mode or mid-debounce.
        if (!isLive && !targetIP && debouncedQueryIP === queryIP) return true;
        return ipInFilter(ev.client_ip, queryIP);
      }
      if (queryPath) {
        // In History mode, once debouncedQueryPath matches queryPath (and no separate pathFilter overrides it),
        // the server already ran ?path= across the full window; still match in Live mode or mid-debounce.
        if (!isLive && !targetPath && debouncedQueryPath === queryPath) return true;
        return pathMatchesFilter(ev.path, queryPath);
      }
      if (q.startsWith('country:')) {
        const want = q.slice('country:'.length).trim();
        return want !== '' && (ev.country ?? '').toLowerCase() === want;
      }
      if (q.startsWith('tag:')) {
        const want = q.slice('tag:'.length).trim();
        return want !== '' && (ev.tags ?? []).some((t) => t.toLowerCase().includes(want));
      }
      if (q.startsWith('asn:')) {
        const want = q.slice('asn:'.length).trim().replace(/^as/, '');
        return want !== '' && String(ev.asn ?? '') === want;
      }
      if (q.startsWith('header_fp:')) {
        const want = q.slice('header_fp:'.length).trim();
        return want !== '' && (ev.header_fp ?? '').toLowerCase().startsWith(want);
      }
      if (q === 'datacenter' || (q.length >= 4 && 'datacenter'.startsWith(q))) {
        if (ev.datacenter) return true;
      }
      return (
        (ev.host ?? '').toLowerCase().includes(q) ||
        (ev.client_ip ?? '').toLowerCase().includes(q) ||
        (ev.prefix ?? '').toLowerCase().includes(q) ||
        (ev.route ?? '').toLowerCase().includes(q) ||
        (ev.reason ?? '').toLowerCase().includes(q) ||
        (ev.tags ?? []).some((t) => t.toLowerCase().includes(q)) ||
        (ev.path ?? '').toLowerCase().includes(q) ||
        (q.length >= 3 && ((ev.content_type ?? '').toLowerCase().includes(q) || (ev.user_agent ?? '').toLowerCase().includes(q) || (ev.referer ?? '').toLowerCase().includes(q))) ||
        (q.length >= 3 && trafficMeta(ev.traffic ?? '').label.toLowerCase().includes(q)) ||
        (q.length >= 3 && `${parseUserAgent(ev.user_agent).browser} ${parseUserAgent(ev.user_agent).platform}`.toLowerCase().includes(q)) ||
        (ev.ja4 ?? '').toLowerCase().includes(q) ||
        (ev.header_fp ?? '').toLowerCase().includes(q) ||
        (ev.country ?? '').toLowerCase() === q ||
        (ev.asn ? `as${ev.asn}` : '').includes(q) ||
        (ev.asn_org ?? '').toLowerCase().includes(q) ||
        (q.length >= 4 && ev.kind.toLowerCase().includes(q))
      );
    });
  }, [sourceEvents, routeFilter, isLive, hostFilter, kindFilters, datacenterOnly, outcomeFilter, tagFilter, ipFilter, headerFPFilter, entityFilter, pathFilter, hideRoutine, query, queryIP, debouncedQueryIP, queryPath, debouncedQueryPath]);

  const hasActiveFilters = Boolean(query.trim() || hostFilter || routeFilter !== 'all' || kindFilters.length > 0 || outcomeFilter !== 'all' || datacenterOnly || tagFilter || ipFilter || headerFPFilter || entityFilter || pathFilter);
  const clearAllFilters = () => {
    setQuery('');
    setHostFilter(null);
    onRouteFilterChange('all');
    setKindFilters([]);
    setOutcomeFilter('all');
    setDatacenterOnly(false);
    setTagFilter('');
    setIpFilter('');
    setHeaderFPFilter('');
    setEntityFilter('');
    setPathFilter('');
  };

  const showDateInTable = useMemo(() => {
    if (!isLive && rangePreset !== '1h') return true;
    const today = new Date().toDateString();
    return filtered.some((ev) => new Date(ev.timestamp).toDateString() !== today);
  }, [isLive, rangePreset, filtered]);

  const visibleRows = isLive ? filtered.slice(0, 200) : filtered;
  const gridRows = useMemo<EventRow[]>(() => (view === 'entity' ? groupByEntity(visibleRows, expanded) : visibleRows), [view, visibleRows, expanded]);
  const routineHidden = useMemo(() => (hideRoutine ? sourceEvents.filter(isRoutineAllow).length : 0), [hideRoutine, sourceEvents]);
  const columns = useMemo(
    () => buildEventColumns({ showDate: showDateInTable, catchAllRoutes, canWrite, onQuickBan, onDecide, onRule: onRuleAction, onThrottle }),
    [showDateInTable, catchAllRoutes, canWrite, onQuickBan, onDecide, onRuleAction, onThrottle],
  );

  return (
    <div className="aegis-page">
      <PageHeader
        title="Events"
        description={
          isLive
            ? `Real-time stream of Aegis decisions (${filtered.length} shown). Click any row to inspect details, or right-click for quick actions.`
            : `Saved event history (${filtered.length} matching of ${historyEvents.length} loaded). Click any row to inspect details, or right-click for quick actions.`
        }
        rightSection={
          <SegmentedControl
            size="xs"
            value={rangePreset}
            onChange={(v) => handleRangeChange(v as RangePreset)}
            data={RANGE_OPTIONS}
          />
        }
      />

      {rangePreset === 'custom' && (
        <SectionCard>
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
        </SectionCard>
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

      {historyError && !isLive && (
        <Alert color="red" variant="light" title="Could not load event history">
          {historyError}
        </Alert>
      )}

      <SectionCard>
        <Stack gap="sm">
          <div className="aegis-filter-bar">
            <TextInput
              size="xs"
              className="aegis-filter-search"
              placeholder="Search IP, CIDR (/56, /24), path (/sign-in), ASN, tag, User-Agent, or reason..."
              leftSection={<IconSearch size={14} />}
              value={query}
              onChange={(e) => setQuery(e.currentTarget.value)}
            />
            <Select
              size="xs"
              placeholder="All domains"
              data={domainOptions}
              value={hostFilter}
              onChange={(v) => setHostFilter(v)}
              searchable
              clearable
              w={190}
              nothingFoundMessage="No matching domain"
            />
            <Select
              size="xs"
              data={siteOptions}
              value={routeFilter}
              allowDeselect={false}
              onChange={(v) => onRouteFilterChange(v ?? 'all')}
              w={150}
            />
            <MultiSelect
              size="xs"
              placeholder="All event kinds"
              data={EVENT_KIND_OPTIONS}
              value={kindFilters}
              onChange={setKindFilters}
              clearable
              searchable
              maxDropdownHeight={260}
              w={220}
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
          </div>

          {historyLoading && !isLive && historyEvents.length === 0 ? (
            <Group gap="xs" py="md" justify="center">
              <Loader size="sm" />
              <Text size="sm" c="dimmed">
                Loading event history...
              </Text>
            </Group>
          ) : (
            <DataTable
              id="events"
              data={gridRows}
              columns={columns}
              getRowId={(ev) => (ev._group ? `group:${ev._group.key}` : `${ev._parent ? 'in:' : ''}${ev._seq ?? eventDedupKey(ev)}`)}
              onRowClick={(ev) => (ev._group ? toggleGroup(ev._group.key) : setSelectedEvent(ev))}
              rowGroup={view === 'entity' ? eventRowGroup : undefined}
              onRowContextMenu={(ev, me) => setCtxMenu({ x: me.clientX, y: me.clientY, event: ev })}
              groupOrder={EVENT_COLUMN_GROUPS}
              height="clamp(520px, calc(100vh - 300px), 840px)"
              empty={
                <EmptyState
                  title={isLive ? 'No matching events in the live buffer' : 'No matching events in this time range'}
                  description={isLive ? 'Switch to 1h, 24h, or 7d above to search saved history.' : undefined}
                />
              }
              toolbar={
                <>
                  {isLive ? (
                    <>
                      <Button
                        variant={paused ? 'filled' : 'default'}
                        color={paused ? 'yellow' : undefined}
                        size="compact-xs"
                        leftSection={paused ? <IconPlayerPlay size={13} /> : <IconPlayerPause size={13} />}
                        onClick={onTogglePause}
                      >
                        {paused ? 'Resume' : 'Pause'}
                      </Button>
                      <Button variant="subtle" color="gray" size="compact-xs" leftSection={<IconTrash size={13} />} onClick={onClear}>
                        Clear
                      </Button>
                    </>
                  ) : (
                    <Button
                      variant="default"
                      size="compact-xs"
                      leftSection={<IconRefresh size={13} />}
                      loading={historyLoading}
                      onClick={() => setRefreshTick((t) => t + 1)}
                    >
                      Refresh
                    </Button>
                  )}
                  <SegmentedControl
                    size="xs"
                    aria-label="Outcome"
                    value={outcomeFilter}
                    onChange={(v) => setOutcomeFilter(v as OutcomeFilter)}
                    data={OUTCOME_OPTIONS.map((o) => ({ value: o.value, label: o.label }))}
                  />
                  <Chip size="xs" variant="light" checked={datacenterOnly} onChange={setDatacenterOnly}>
                    Datacenter only
                  </Chip>
                  <SegmentedControl
                    size="xs"
                    aria-label="Rows"
                    value={view}
                    onChange={(v) => setView(v as EventsView)}
                    data={[
                      { value: 'flat', label: 'Flat' },
                      { value: 'entity', label: 'By entity' },
                    ]}
                  />
                  <Tooltip
                    withArrow
                    multiline
                    w={280}
                    label="Hides requests an Allow rule let through (reason policy:<rule>, such as an analytics endpoint) that nothing flagged. Blocks, challenges and flagged requests always show."
                  >
                    <Chip size="xs" variant="light" checked={hideRoutine} onChange={setHideRoutine}>
                      Hide allow-rule traffic
                    </Chip>
                  </Tooltip>
                  {tagFilter && (
                    <Badge
                      size="sm"
                      variant="light"
                      color="yellow"
                      tt="none"
                      data-testid="active-tag-filter"
                      rightSection={
                        <ActionIcon size={14} variant="transparent" color="yellow" onClick={() => setTagFilter('')} aria-label="Clear tag filter">
                          <IconX size={11} />
                        </ActionIcon>
                      }
                    >
                      Tag: {tagFilter}
                    </Badge>
                  )}
                  {ipFilter && (
                    <Badge
                      size="sm"
                      variant="light"
                      color="blue"
                      tt="none"
                      data-testid="active-ip-filter"
                      rightSection={
                        <ActionIcon size={14} variant="transparent" color="blue" onClick={() => setIpFilter('')} aria-label="Clear IP filter">
                          <IconX size={11} />
                        </ActionIcon>
                      }
                    >
                      IP: {ipFilter}
                    </Badge>
                  )}
                  {headerFPFilter && (
                    <Badge
                      size="sm"
                      variant="light"
                      color="violet"
                      tt="none"
                      ff="monospace"
                      data-testid="active-header-fp-filter"
                      rightSection={
                        <ActionIcon size={14} variant="transparent" color="violet" onClick={() => setHeaderFPFilter('')} aria-label="Clear header fingerprint filter">
                          <IconX size={11} />
                        </ActionIcon>
                      }
                    >
                      Header FP: {headerFPFilter}
                    </Badge>
                  )}
                  {entityFilter && (
                    <Badge
                      size="sm"
                      variant="light"
                      color="grape"
                      tt="none"
                      data-testid="active-entity-filter"
                      rightSection={
                        <ActionIcon size={14} variant="transparent" color="grape" onClick={() => setEntityFilter('')} aria-label="Clear entity filter">
                          <IconX size={11} />
                        </ActionIcon>
                      }
                    >
                      Entity: {entityFilter}
                    </Badge>
                  )}
                  {pathFilter && (
                    <Badge
                      size="sm"
                      variant="light"
                      color="teal"
                      tt="none"
                      ff="monospace"
                      data-testid="active-path-filter"
                      rightSection={
                        <ActionIcon size={14} variant="transparent" color="teal" onClick={() => setPathFilter('')} aria-label="Clear path filter">
                          <IconX size={11} />
                        </ActionIcon>
                      }
                    >
                      Path: {pathFilter}
                    </Badge>
                  )}
                  <Button
                    variant="subtle"
                    color="gray"
                    size="compact-xs"
                    leftSection={<IconDownload size={13} />}
                    disabled={filtered.length === 0}
                    onClick={() => downloadEventsCSV(filtered)}
                  >
                    CSV
                  </Button>
                  <Text size="xs" c="dimmed">
                    {visibleRows.length} shown{routineHidden > 0 ? ` · ${routineHidden} allow-rule hidden` : ''}
                    {paused && isLive ? ' · paused' : ''}
                  </Text>
                </>
              }
            />
          )}

          {!isLive && visibleRows.length > 0 && (
            <Group justify="space-between" align="center" pt="xs">
              <Text size="xs" c="dimmed">
                Showing {visibleRows.length}
                {visibleRows.length !== historyEvents.length ? ` matching of ${historyEvents.length}` : ''} loaded events
                {isPersistentHistoryBackend(historyConfig?.backend) &&
                effectiveAllowedSamplePercent(historyConfig) < 100 &&
                (kindFilters.length === 0 || kindFilters.includes('request.allowed'))
                  ? ` (routine allowed visits sampled at ${effectiveAllowedSamplePercent(historyConfig)}%; notable and agent events always kept; timeline totals are exact)`
                  : ''}
              </Text>
              {hasMore ? (
                <Button
                  size="xs"
                  variant="default"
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
      </SectionCard>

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
                <Badge color={actionColor(selectedEvent.action)} variant="light">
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
            <SectionCard>
              <div className="aegis-kv-grid">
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
                <div>
                  <Text size="xs" c="dimmed">Mode</Text>
                  <Text size="xs">{selectedEvent.mode === 'shadow' ? 'Watch only' : selectedEvent.mode || '-'}</Text>
                </div>
                <div>
                  <Text size="xs" c="dimmed">Route</Text>
                  <Group gap={4}>
                    <Text size="xs">{selectedEvent.route || '-'}</Text>
                    {selectedEvent.route && catchAllRoutes.includes(selectedEvent.route) && (
                      <Badge size="xs" variant="default">catch-all</Badge>
                    )}
                  </Group>
                </div>
                {selectedEvent.path && (
                  <div className="aegis-kv-full">
                    <Text size="xs" c="dimmed">Request (click path to filter)</Text>
                    <Group gap={6} wrap="wrap" align="center" mt={2}>
                      {selectedEvent.method && <Code>{selectedEvent.method}</Code>}
                      <Tooltip label={`Filter events by ${selectedEvent.path}`} withArrow>
                        <Badge
                          size="xs"
                          variant="default"
                          tt="none"
                          ff="monospace"
                          style={{ cursor: 'pointer' }}
                          onClick={() => {
                            setPathFilter(selectedEvent.path!);
                            setSelectedEvent(null);
                          }}
                        >
                          {selectedEvent.path}
                        </Badge>
                      </Tooltip>
                    </Group>
                  </div>
                )}
                {selectedEvent.user_agent && (
                  <div className="aegis-kv-full">
                    <Text size="xs" c="dimmed">User-Agent</Text>
                    <Code className="aegis-code-wrap">{selectedEvent.user_agent}</Code>
                  </div>
                )}
                {selectedEvent.status_code ? (
                  <div className="aegis-kv-full">
                    <Text size="xs" c="dimmed">Response</Text>
                    <Code className="aegis-code-wrap">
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
                  <div className="aegis-kv-full">
                    <Text size="xs" c="dimmed">Referer</Text>
                    <Code className="aegis-code-wrap">{selectedEvent.referer}</Code>
                  </div>
                )}
                {(selectedEvent.profile || selectedEvent.protocol || selectedEvent.verified || selectedEvent.pass_tier) && (
                  <div className="aegis-kv-full">
                    <Text size="xs" c="dimmed">Evaluated as</Text>
                    <Code className="aegis-code-wrap">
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
                  <div className="aegis-kv-full">
                    <Text size="xs" c="dimmed">Signals (click to filter)</Text>
                    <Group gap={4} mt={2}>
                      {selectedEvent.tags.map((t) => (
                        <Tooltip key={t} label={`Show events tagged ${t}`} withArrow>
                          <Badge
                            size="xs"
                            variant="default"
                            tt="none"
                            style={{ cursor: 'pointer' }}
                            onClick={() => {
                              setTagFilter(t);
                              setSelectedEvent(null);
                            }}
                          >
                            {t}
                          </Badge>
                        </Tooltip>
                      ))}
                    </Group>
                  </div>
                )}
                {requestDetailsLine(selectedEvent) && (
                  <div className="aegis-kv-full">
                    <Text size="xs" c="dimmed">Request details</Text>
                    <Code className="aegis-code-wrap">{requestDetailsLine(selectedEvent)}</Code>
                  </div>
                )}
              </div>
            </SectionCard>

            <SectionCard title="Visitor">
              <KeyValueList
                items={[
                  {
                    label: 'Client IP',
                    value: selectedEvent.client_ip ? (
                      <Tooltip label={`Filter events by ${selectedEvent.client_ip}`} withArrow>
                        <Badge
                          size="xs"
                          variant="default"
                          tt="none"
                          ff="monospace"
                          style={{ cursor: 'pointer' }}
                          onClick={() => {
                            setIpFilter(selectedEvent.client_ip!);
                            setSelectedEvent(null);
                          }}
                        >
                          {selectedEvent.client_ip}
                        </Badge>
                      </Tooltip>
                    ) : (
                      '-'
                    ),
                  },
                  {
                    label: 'Subnet prefix',
                    value: selectedEvent.prefix ? (
                      <Tooltip label={`Filter events in subnet ${selectedEvent.prefix}`} withArrow>
                        <Badge
                          size="xs"
                          variant="default"
                          tt="none"
                          ff="monospace"
                          style={{ cursor: 'pointer' }}
                          onClick={() => {
                            setIpFilter(selectedEvent.prefix!);
                            setSelectedEvent(null);
                          }}
                        >
                          {selectedEvent.prefix}
                        </Badge>
                      </Tooltip>
                    ) : (
                      '-'
                    ),
                  },
                  { label: 'ASN', value: selectedEvent.asn ? `AS${selectedEvent.asn}` : '-', mono: true },
                  ...(selectedEvent.asn_org ? [{ label: 'Network org', value: selectedEvent.asn_org }] : []),
                  ...(selectedEvent.traffic
                    ? [{ label: 'Client type', value: <Badge size="xs" variant="light" color={trafficMeta(selectedEvent.traffic).color}>{trafficMeta(selectedEvent.traffic).label}</Badge> }]
                    : []),
                  {
                    label: 'Network type',
                    value: selectedEvent.datacenter ? <StatusBadge size="xs" tone="tag">Datacenter / cloud</StatusBadge> : 'Standard / unknown',
                  },
                  { label: 'Country', value: selectedEvent.country || '-', mono: true },
                  { label: 'JA4', value: selectedEvent.ja4 || '-', mono: true },
                  ...(selectedEvent.header_fp
                    ? [
                        {
                          label: 'Header fingerprint',
                          value: (
                            <Tooltip label={`Filter events with header fingerprint ${selectedEvent.header_fp}`} withArrow>
                              <Badge
                                size="xs"
                                variant="default"
                                tt="none"
                                ff="monospace"
                                style={{ cursor: 'pointer' }}
                                onClick={() => {
                                  setHeaderFPFilter(selectedEvent.header_fp!);
                                  setSelectedEvent(null);
                                }}
                              >
                                {selectedEvent.header_fp}
                              </Badge>
                            </Tooltip>
                          ),
                        },
                      ]
                    : []),
                  ...(selectedEvent.token_id ? [{ label: 'Token ID', value: selectedEvent.token_id, mono: true }] : []),
                ]}
              />
            </SectionCard>

            {selectedEvent.reason && (
              <Stack gap="xs">
                <Group gap="xs" align="center">
                  <GroupHeading>Decision reason</GroupHeading>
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
                  variant="default"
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
                  Test request
                </Button>
              )}
              <RuleActionsMenu
                asButton
                {...eventSubject(selectedEvent)}
                disabled={!canWrite}
                onRule={(d) => {
                  const route = selectedEvent.route;
                  setSelectedEvent(null);
                  onRuleAction(d, route);
                }}
                onDecide={(d) => {
                  setSelectedEvent(null);
                  onDecide(d);
                }}
                onThrottle={
                  onThrottle
                    ? (target) => {
                        setSelectedEvent(null);
                        onThrottle(target);
                      }
                    : undefined
                }
              />
              {selectedEvent.host && selectedEvent.route && catchAllRoutes.includes(selectedEvent.route) && (
                <Button
                  size="xs"
                  variant="default"
                  leftSection={<IconPlus size={14} />}
                  onClick={() => {
                    const h = selectedEvent.host!;
                    setSelectedEvent(null);
                    onAddSiteForHost(h);
                  }}
                >
                  Add route for {selectedEvent.host}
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
                  Open route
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
                        onQuickBan(selectedEvent.client_ip!, '1h', 'ip');
                        setSelectedEvent(null);
                      }}
                    >
                      Ban IP (1h)
                    </Button>
                  </span>
                </Tooltip>
              )}
              {selectedEvent.prefix && (
                <Tooltip label={canWrite ? `Add a 24-hour subnet ban on ${selectedEvent.prefix}` : 'Read-only mode'} withArrow>
                  <span>
                    <Button
                      size="xs"
                      color="red"
                      variant="outline"
                      disabled={!canWrite}
                      leftSection={<IconBan size={14} />}
                      onClick={() => {
                        onQuickBan(selectedEvent.prefix!, '24h', 'prefix');
                        setSelectedEvent(null);
                      }}
                    >
                      Ban subnet ({selectedEvent.prefix}) (24h)
                    </Button>
                  </span>
                </Tooltip>
              )}
            </Group>
          </Stack>
        )}
      </Drawer>

      {ctxMenu && (
        <RowContextMenu
          x={ctxMenu.x}
          y={ctxMenu.y}
          subject={eventSubject(ctxMenu.event)}
          canWrite={canWrite}
          onClose={() => setCtxMenu(null)}
          onInspect={() => setSelectedEvent(ctxMenu.event)}
          onTestRequest={
            ctxMenu.event.client_ip
              ? () =>
                  onTestRequest({
                    client_ip: ctxMenu.event.client_ip,
                    host: ctxMenu.event.host,
                    route: ctxMenu.event.route,
                    asn: ctxMenu.event.asn,
                    country: ctxMenu.event.country,
                    ja4: ctxMenu.event.ja4,
                  })
              : undefined
          }
          onRule={(d) => onRuleAction(d, ctxMenu.event.route)}
          onDecide={onDecide}
          onThrottle={onThrottle}
          onFilterHost={ctxMenu.event.host ? () => setHostFilter(ctxMenu.event.host!) : undefined}
          onFilterIP={ctxMenu.event.client_ip ? () => setIpFilter(ctxMenu.event.client_ip!) : undefined}
          onFilterPrefix={ctxMenu.event.prefix ? () => setIpFilter(ctxMenu.event.prefix!) : undefined}
          onFilterHeaderFP={ctxMenu.event.header_fp ? () => setHeaderFPFilter(ctxMenu.event.header_fp!) : undefined}
          onFilterASN={ctxMenu.event.asn ? () => setQuery(`asn:${ctxMenu.event.asn}`) : undefined}
          onFilterEntity={ctxMenu.event.entity_id ? () => setEntityFilter(ctxMenu.event.entity_id!) : undefined}
          hostLabel={ctxMenu.event.host}
        />
      )}
    </div>
  );
}
