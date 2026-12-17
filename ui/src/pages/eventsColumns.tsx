import { ActionIcon, Badge, Code, Group, Text, Tooltip } from '@mantine/core';
import { IconBan, IconChevronDown, IconChevronRight } from '@tabler/icons-react';
import { DataColumn, dataCol } from '../components/DataTable';
import { DecisionRequest, RuleActionsMenu } from '../components/RuleActionsMenu';
import { eventSubject, type ThrottleTarget } from '../utils/ruleActions';
import type { RuleDraft } from '../utils/ruleBuilder';
import { actionColor, eventKindColor, formatBytes } from '../api/client';
import { isNotableSignalTag, outcomeLabel } from '../utils/outcome';
import { trafficMeta } from '../utils/traffic';
import { EventRow, entityName } from '../utils/eventGroups';
import { parseUserAgent } from '../utils/userAgent';

// Every flat field of an event is a column here; the Columns picker on the table decides which show.

export function formatEventTime(iso: string, showDate: boolean): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const time = { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false } as const;
  return showDate ? d.toLocaleString(undefined, { month: 'short', day: 'numeric', ...time }) : d.toLocaleTimeString(undefined, time);
}

// Short names for the built-in checks; a plugin's check shows under its own name.
const checkName = (name: string) => ({ automation: 'auto', interaction: 'input' })[name] ?? name;

export function reasonBadge(reason?: string, mode?: string): { color: string; label: string; detail: string } | null {
  if (!reason) return null;
  // The challenge ladder: "<check>-stepup:<tags>" sent the visitor to press and hold; "stepup:hold" passed it.
  const step = /^([a-z0-9_.]+(?:-[a-z0-9_.]+)*?)-stepup(-code)?(?::(.*))?$/.exec(reason);
  if (step) {
    return { color: 'yellow', label: `${checkName(step[1])} (${step[2] ? 'code' : 'hold'} asked)`, detail: step[3] ?? '' };
  }
  const passed = /^stepup:(hold|code)(?:; )?(.*)$/.exec(reason);
  if (passed) {
    return { color: 'teal', label: passed[1] === 'hold' ? 'passed hold' : 'passed code', detail: passed[2] };
  }
  if (reason === 'hold:not_held') {
    return { color: 'red', label: 'hold failed', detail: 'the button was not held for the whole time' };
  }
  if (reason === 'code:wrong') {
    return { color: 'yellow', label: 'wrong code', detail: 'a new code is shown until the tries run out' };
  }
  if (reason.endsWith(':proven')) {
    return { color: 'red', label: 'proven bot', detail: `gave an answer only software could see (${reason.slice(0, -':proven'.length)})` };
  }
  if (reason.startsWith('automation-observed:')) {
    return { color: 'yellow', label: 'auto (observed)', detail: reason.slice('automation-observed:'.length) };
  }
  if (reason.startsWith('automation:')) {
    return { color: 'red', label: 'auto (blocked)', detail: reason.slice('automation:'.length) };
  }
  const observed = /^([a-z0-9_.]+(?:-[a-z0-9_.]+)*?)-observed(?::(.*))?$/.exec(reason);
  if (observed) {
    return { color: 'yellow', label: `${checkName(observed[1])} (observed)`, detail: observed[2] ?? '' };
  }
  if (reason.startsWith('waf:')) {
    return {
      color: mode === 'shadow' ? 'yellow' : 'red',
      label: mode === 'shadow' ? 'waf (observed)' : 'waf (blocked)',
      detail: reason.slice('waf:'.length),
    };
  }
  if (reason.startsWith('trap:')) {
    return { color: 'red', label: 'trap', detail: reason.slice('trap:'.length) };
  }
  if (reason.startsWith('honeypot:')) {
    return { color: 'red', label: 'honeypot', detail: reason.slice('honeypot:'.length).trim() };
  }
  return null;
}

const dash = <Text size="xs" c="dimmed">-</Text>;
const mono = (v?: string | number) => (v === undefined || v === '' ? dash : <Text size="xs" ff="monospace" truncate="end">{v}</Text>);
const plain = (v?: string | number) => (v === undefined || v === '' ? dash : <Text size="xs" truncate="end">{v}</Text>);

interface Opts {
  showDate: boolean;
  catchAllRoutes: string[];
  canWrite: boolean;
  onQuickBan: (key: string, ttl?: string, scope?: 'ip' | 'prefix') => void;
  onDecide: (d: DecisionRequest) => void;
  /** 1-click rule: opens the rule builder filled in, on the profile of the event's route. */
  onRule: (draft: RuleDraft, route?: string) => void;
  /** Optional crawler pacing handler (shown when the crawler_throttle add-on is present & writable). */
  onThrottle?: (target: ThrottleTarget) => void;
}

type Col = DataColumn<EventRow>;

const col = dataCol<EventRow>;

/** Headings of the Columns picker, in the order they are listed. */
export const EVENT_COLUMN_GROUPS = ['Network & Client', 'Request', 'Response', 'Decision & Signals'];
const NET = 'Network & Client';
const REQ = 'Request';
const RES = 'Response';
const DEC = 'Decision & Signals';

const yes = (v?: boolean) => (v ? <Badge size="xs" variant="light" color="teal">Yes</Badge> : dash);

export function buildEventColumns({ showDate, catchAllRoutes, canWrite, onQuickBan, onDecide, onRule, onThrottle }: Opts): Col[] {
  return [
    col('time', 'Time', (e) => e.timestamp, (e) => <Text size="xs" ff="monospace" c="dimmed">{formatEventTime(e.timestamp, showDate)}</Text>, {
      group: DEC, defaultVisible: true, width: 112, title: (e) => new Date(e.timestamp).toLocaleString(),
    }),
    col('entity', 'Who', (e) => (e._group ? `${e._group.label} ${e._group.count}` : entityName(e)), whoCell, {
      group: DEC, defaultVisible: true, width: 130, title: (e) => e.entity_id,
    }),
    col('outcome', 'Outcome', (e) => outcomeLabel(e._group?.worst ?? e).label, (e) => {
      const o = outcomeLabel(e._group?.worst ?? e);
      return (
        <Group gap={4} wrap="nowrap">
          <Badge size="xs" color={o.color} variant="light">{o.label}</Badge>
          {o.watch && (
            <Tooltip label="Watch only: observed without enforcing on this request." withArrow>
              <Badge size="xs" color="yellow" variant="light">Watch</Badge>
            </Tooltip>
          )}
        </Group>
      );
    }, { group: DEC, defaultVisible: true, width: 132 }),
    col('host', 'Host', (e) => e.host ?? '', (e) => (e.host ? <Code>{e.host}</Code> : dash), { group: REQ, defaultVisible: true, width: 126, title: (e) => e.host }),
    col('path', 'Path', (e) => e.path ?? '', (e) => (e.path ? mono(`${e.method ? `${e.method} ` : ''}${e.path}`) : <Text size="xs" c="dimmed" title="Turn on Integrations, Event history, Request details to record paths">-</Text>), {
      group: REQ, defaultVisible: true, width: 130, title: (e) => (e.path ? `${e.method ?? ''} ${e.path}`.trim() : undefined),
    }),
    col('ip', 'IP', (e) => e.client_ip ?? '', (e) => (e.client_ip ? <Code>{e.client_ip}</Code> : dash), { group: NET, defaultVisible: true, width: 150, title: (e) => e.client_ip }),
    col('network', 'Network', (e) => e.asn_org ?? (e.asn ? `AS${e.asn}` : ''), (e) => (
      <Group gap={5} wrap="nowrap">
        <Text size="xs" c="dimmed" ff="monospace">{e.asn ? `AS${e.asn}` : '-'}</Text>
        {e.asn_org && <Text size="xs" c="dimmed" truncate="end">{e.asn_org}</Text>}
        {e.datacenter && <Badge size="xs" variant="light" color="gray" className="aegis-no-shrink">DC</Badge>}
      </Group>
    ), { group: NET, defaultVisible: true, width: 150, title: (e) => [e.client_ip, e.asn ? `AS${e.asn}` : '', e.asn_org].filter(Boolean).join(' · ') }),
    col('client', 'Client', (e) => trafficMeta(e.traffic ?? '').label, trafficBadge, { group: NET, width: 90 }),
    col('reason', 'Reason', (e) => [e.reason ?? '', ...(e.tags ?? [])].filter(Boolean).join(' '), (e) => {
      const tag = reasonBadge(e.reason, e.mode);
      if (tag) {
        return (
          <Group gap={6} wrap="nowrap">
            <Badge size="xs" variant="light" color={tag.color} className="aegis-no-shrink">{tag.label}</Badge>
            <Text size="xs" c="dimmed" truncate="end">{tag.detail || '-'}</Text>
          </Group>
        );
      }
      const signals = (e.tags ?? []).filter(isNotableSignalTag);
      if (signals.length > 0) {
        const shown = signals.slice(0, 2);
        const extra = signals.length - shown.length;
        return (
          <Group gap={4} wrap="nowrap">
            {shown.map((s) => (
              <Badge key={s} size="xs" variant="light" color={e.kind === 'request.allowed' ? 'yellow' : 'gray'} tt="none" className="aegis-no-shrink">
                {s}
              </Badge>
            ))}
            {extra > 0 && <Text size="xs" c="dimmed" className="aegis-no-shrink">+{extra}</Text>}
            {e.reason && <Text size="xs" c="dimmed" truncate="end">{e.reason}</Text>}
          </Group>
        );
      }
      return plain(e.reason);
    }, { group: DEC, defaultVisible: true, width: 170, title: (e) => [e.reason, ...(e.tags ?? [])].filter(Boolean).join(' · ') }),
    col('ban', 'Ban', () => '', (e) => (
      e.client_ip ? (
        <Tooltip label={canWrite ? `Ban ${e.client_ip} for 1h` : 'Read-only mode'} withArrow>
          <span>
            <ActionIcon size="sm" variant="subtle" color="red" disabled={!canWrite} onClick={() => onQuickBan(e.client_ip!)} aria-label={`Ban ${e.client_ip}`}>
              <IconBan size={15} />
            </ActionIcon>
          </span>
        </Tooltip>
      ) : null
    ), { defaultVisible: true, width: 54, fixed: true, pinRight: true }),
    col('rule', 'Rule', () => '', (e) => (
      <RuleActionsMenu
        {...eventSubject(e)}
        disabled={!canWrite}
        onRule={(d) => onRule(d, e.route)}
        onDecide={onDecide}
        onThrottle={onThrottle}
      />
    ), { defaultVisible: true, width: 58, fixed: true, pinRight: true }),

    // Network & Client
    col('prefix', 'Prefix', (e) => e.prefix ?? '', (e) => mono(e.prefix), { group: NET, width: 130, title: (e) => e.prefix }),
    col('asn', 'ASN', (e) => e.asn ?? 0, (e) => mono(e.asn ? `AS${e.asn}` : undefined), { group: NET, width: 90 }),
    col('asn_org', 'ASN org', (e) => e.asn_org ?? '', (e) => plain(e.asn_org), { group: NET, width: 160, title: (e) => e.asn_org }),
    col('country', 'Country', (e) => e.country ?? '', (e) => plain(e.country), { group: NET, width: 80 }),
    col('datacenter', 'Datacenter', (e) => Boolean(e.datacenter), (e) => (e.datacenter ? <Badge size="xs" variant="light" color="gray">Yes</Badge> : dash), { group: NET, width: 90 }),
    col('verified', 'Verified', (e) => Boolean(e.verified), (e) => yes(e.verified), { group: NET, width: 80, title: () => 'The request proved what it is (a crawler\'s published address or a verified bot signature)' }),
    col('verified_caller', 'Verified caller', (e) => e.verified_caller ?? '', (e) => mono(e.verified_caller), { group: NET, width: 140, title: (e) => e.verified_caller }),
    col('browser', 'Browser', (e) => parseUserAgent(e.user_agent).browser, (e) => plain(parseUserAgent(e.user_agent).browser), { group: NET, width: 120, title: (e) => parseUserAgent(e.user_agent).browser }),
    col('platform', 'Platform', (e) => parseUserAgent(e.user_agent).platform, (e) => plain(parseUserAgent(e.user_agent).platform), { group: NET, width: 120, title: (e) => parseUserAgent(e.user_agent).platform }),
    col('user_agent', 'User-Agent', (e) => e.user_agent ?? '', (e) => plain(e.user_agent), { group: NET, width: 220, title: (e) => e.user_agent }),
    col('ja4', 'JA4', (e) => e.ja4 ?? '', (e) => mono(e.ja4), { group: NET, width: 200, title: (e) => e.ja4 }),
    col('header_fp', 'Header FP', (e) => e.header_fp ?? '', (e) => mono(e.header_fp), { group: NET, width: 210, title: (e) => e.header_fp }),
    col('tls_sni', 'TLS SNI', (e) => e.tls_sni ?? '', (e) => mono(e.tls_sni), { group: NET, width: 150, title: (e) => e.tls_sni }),
    col('language', 'Language', (e) => e.accept_language ?? '', (e) => mono(e.accept_language), { group: NET, width: 90 }),

    // Request
    col('route', 'Route', (e) => e.route ?? '', (e) => (
      <Group gap={4} wrap="nowrap">
        <Text size="xs" truncate="end">{e.route || '-'}</Text>
        {e.route && catchAllRoutes.includes(e.route) && <Badge size="xs" color="gray" variant="light" className="aegis-no-shrink">catch-all</Badge>}
      </Group>
    ), { group: REQ, width: 130, title: (e) => e.route }),
    col('method', 'Method', (e) => e.method ?? '', (e) => mono(e.method), { group: REQ, width: 80 }),
    col('referer', 'Referer', (e) => e.referer ?? '', (e) => mono(e.referer), { group: REQ, width: 200, title: (e) => e.referer }),
    col('protocol', 'Protocol', (e) => e.protocol ?? '', (e) => plain(e.protocol), { group: REQ, width: 90 }),
    col('http_proto', 'HTTP version', (e) => e.http_proto ?? '', (e) => mono(e.http_proto), { group: REQ, width: 100 }),
    col('mcp_method', 'MCP method', (e) => e.mcp_method ?? '', (e) => mono(e.mcp_method), { group: REQ, width: 120, title: (e) => e.mcp_method }),
    col('mcp_tool', 'MCP tool', (e) => e.mcp_tool ?? '', (e) => mono(e.mcp_tool), { group: REQ, width: 130, title: (e) => e.mcp_tool }),
    col('sec_fetch_site', 'Fetch site', (e) => e.sec_fetch_site ?? '', (e) => plain(e.sec_fetch_site), { group: REQ, width: 100 }),
    col('sec_fetch_mode', 'Fetch mode', (e) => e.sec_fetch_mode ?? '', (e) => plain(e.sec_fetch_mode), { group: REQ, width: 100 }),
    col('request_bytes', 'Req size', (e) => e.request_bytes ?? -1, (e) => (e.request_bytes ? mono(formatBytes(e.request_bytes)) : dash), { group: REQ, width: 90, align: 'right' }),

    // Response
    col('status', 'Status', (e) => e.status_code ?? 0, (e) => (e.status_code ? <Badge size="xs" variant="light" color={e.status_code >= 500 ? 'red' : e.status_code >= 400 ? 'yellow' : 'gray'}>{e.status_code}</Badge> : dash), { group: RES, width: 80 }),
    col('latency', 'Latency', (e) => e.latency_ms ?? -1, (e) => (e.latency_ms !== undefined ? mono(`${e.latency_ms} ms`) : dash), { group: RES, width: 90, align: 'right' }),
    col('size', 'Resp size', (e) => e.response_bytes ?? -1, (e) => (e.response_bytes ? mono(formatBytes(e.response_bytes)) : dash), { group: RES, width: 90, align: 'right' }),
    col('content_type', 'Content-Type', (e) => e.content_type ?? '', (e) => mono(e.content_type), { group: RES, width: 130, title: (e) => e.content_type }),

    // Decision & Signals
    col('tags', 'Tags', (e) => (e.tags ?? []).join(' '), (e) => (
      e.tags?.length ? (
        <Group gap={4} wrap="nowrap">
          {e.tags.map((t) => <Badge key={t} size="xs" variant="light" color="gray" tt="none" className="aegis-no-shrink">{t}</Badge>)}
        </Group>
      ) : dash
    ), { group: DEC, width: 220, title: (e) => e.tags?.join(', ') }),
    col('profile', 'Profile', (e) => e.profile ?? '', (e) => plain(e.profile), { group: DEC, width: 100 }),
    col('score', 'Score', (e) => e.score, (e) => <Text size="xs" fw={600}>{e.score}</Text>, { group: DEC, width: 70, align: 'right' }),
    col('action', 'Action', (e) => e.action ?? '', (e) => (e.action ? <Badge size="xs" color={actionColor(e.action)} variant="outline">{e.action}</Badge> : dash), { group: DEC, width: 100 }),
    col('mode', 'Mode', (e) => e.mode ?? '', (e) => plain(e.mode === 'shadow' ? 'Watch' : e.mode === 'enforce' ? 'Enforce' : e.mode), { group: DEC, width: 90 }),
    col('pass_tier', 'Pass cookie', (e) => e.pass_tier ?? '', (e) => plain(e.pass_tier), { group: DEC, width: 100, title: (e) => (e.pass_tier ? `A pass cookie had already cleared ${e.pass_tier}` : undefined) }),
    col('token_id', 'Token ID', (e) => e.token_id ?? '', (e) => mono(e.token_id), { group: DEC, width: 130, title: (e) => e.token_id }),
    col('kind', 'Event kind', (e) => e.kind, (e) => <Badge size="xs" color={eventKindColor(e.kind)} variant="light">{e.kind}</Badge>, { group: DEC, width: 150 }),
  ];
}

/** The entity: a By-entity parent row shows how many requests and IPs it holds; its events are indented under it. */
function whoCell(e: EventRow) {
  const g = e._group;
  if (g) {
    return (
      <Group gap={5} wrap="nowrap" data-testid="entity-group">
        {g.expanded ? <IconChevronDown size={13} /> : <IconChevronRight size={13} />}
        <Text size="xs" fw={600} truncate="end">{g.label}</Text>
        <Badge size="xs" variant="light" color="gray" className="aegis-no-shrink">{g.count}×</Badge>
        {g.ips > 1 && <Text size="xs" c="dimmed" className="aegis-no-shrink">{g.ips} IPs</Text>}
      </Group>
    );
  }
  if (e._parent) {
    return <Text size="xs" c="dimmed" pl={18}>└</Text>;
  }
  // A visitor's name is its IP, already a column: show what kind of client it is instead.
  if (!e.entity_kind || e.entity_kind === 'visitor') return trafficBadge(e);
  return <Text size="xs" truncate="end">{entityName(e)}</Text>;
}

function trafficBadge(e: EventRow) {
  if (!e.traffic || e.traffic === 'unknown') return dash;
  const t = trafficMeta(e.traffic);
  return (
    <Tooltip label={t.tip} withArrow multiline w={240}>
      <Badge size="xs" variant="light" color={t.color}>{t.label}</Badge>
    </Tooltip>
  );
}
