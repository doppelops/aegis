import { ActionIcon, Badge, Code, Group, Text, Tooltip } from '@mantine/core';
import { IconBan } from '@tabler/icons-react';
import { ColumnDef } from '@tanstack/react-table';
import { dataCol } from '../components/DataTable';
import { RuleActionsMenu } from '../components/RuleActionsMenu';
import type { RuleDraft } from '../utils/ruleBuilder';
import { AegisEvent, actionColor, eventKindColor, formatBytes } from '../api/client';
import { outcomeLabel } from '../utils/outcome';
import { trafficMeta } from '../utils/traffic';
import { parseUserAgent } from '../utils/userAgent';

// Every flat field of an event is a column here; the Columns picker on the table decides which show.

export function formatEventTime(iso: string, showDate: boolean): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const time = { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false } as const;
  return showDate ? d.toLocaleString(undefined, { month: 'short', day: 'numeric', ...time }) : d.toLocaleTimeString(undefined, time);
}

export function reasonBadge(reason?: string, mode?: string): { color: string; label: string; detail: string } | null {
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

const dash = <Text size="xs" c="dimmed">-</Text>;
const mono = (v?: string | number) => (v === undefined || v === '' ? dash : <Text size="xs" ff="monospace" truncate="end">{v}</Text>);
const plain = (v?: string | number) => (v === undefined || v === '' ? dash : <Text size="xs" truncate="end">{v}</Text>);

interface Opts {
  showDate: boolean;
  catchAllRoutes: string[];
  canWrite: boolean;
  onQuickBan: (ip: string) => void;
  /** 1-click rule: opens the rule builder filled in, on the profile of the event's route. */
  onRule: (draft: RuleDraft, route?: string) => void;
}

type Col = ColumnDef<AegisEvent, unknown>;

const col = dataCol<AegisEvent>;

export function buildEventColumns({ showDate, catchAllRoutes, canWrite, onQuickBan, onRule }: Opts): Col[] {
  return [
    col('time', 'Time', (e) => e.timestamp, (e) => <Text size="xs" ff="monospace" c="dimmed">{formatEventTime(e.timestamp, showDate)}</Text>, {
      defaultVisible: true, width: 96, title: (e) => new Date(e.timestamp).toLocaleString(),
    }),
    col('outcome', 'Outcome', (e) => outcomeLabel(e).label, (e) => {
      const o = outcomeLabel(e);
      return (
        <Group gap={4} wrap="nowrap">
          <Badge size="xs" color={o.color} variant="light">{o.label}</Badge>
          {o.watch && (
            <Tooltip label="Watch only: this request was let through. It is also listed as allowed." withArrow>
              <Badge size="xs" color="yellow" variant="light">Watch</Badge>
            </Tooltip>
          )}
        </Group>
      );
    }, { defaultVisible: true, width: 110 }),
    col('host', 'Host', (e) => e.host ?? '', (e) => (e.host ? <Code>{e.host}</Code> : dash), { defaultVisible: true, width: 150, title: (e) => e.host }),
    col('path', 'Path', (e) => e.path ?? '', (e) => (e.path ? mono(`${e.method ? `${e.method} ` : ''}${e.path}`) : <Text size="xs" c="dimmed" title="Turn on Protection, Event history, Request details to record paths">-</Text>), {
      defaultVisible: true, width: 170, title: (e) => (e.path ? `${e.method ?? ''} ${e.path}`.trim() : undefined),
    }),
    col('network', 'Network', (e) => e.asn_org ?? (e.asn ? `AS${e.asn}` : e.client_ip ?? ''), (e) => (
      <Group gap={5} wrap="nowrap">
        <Text size="xs" c="dimmed" ff="monospace">{e.asn ? `AS${e.asn}` : e.client_ip || '-'}</Text>
        {e.asn_org && <Text size="xs" c="dimmed" truncate="end">{e.asn_org}</Text>}
        {e.datacenter && <Badge size="xs" variant="light" color="violet" style={{ flexShrink: 0 }}>DC</Badge>}
      </Group>
    ), { defaultVisible: true, width: 190, title: (e) => [e.client_ip, e.asn ? `AS${e.asn}` : '', e.asn_org].filter(Boolean).join(' · ') }),
    col('client', 'Client', (e) => trafficMeta(e.traffic ?? '').label, (e) => (e.traffic && e.traffic !== 'unknown' ? (
      <Tooltip label={trafficMeta(e.traffic).tip} withArrow multiline w={240}>
        <Badge size="xs" variant="light" color={trafficMeta(e.traffic).color}>{trafficMeta(e.traffic).label}</Badge>
      </Tooltip>
    ) : dash), { defaultVisible: true, width: 110 }),
    col('reason', 'Reason', (e) => e.reason ?? '', (e) => {
      const tag = reasonBadge(e.reason, e.mode);
      if (!tag) return plain(e.reason);
      return (
        <Group gap={6} wrap="nowrap">
          <Badge size="xs" variant="light" color={tag.color} style={{ flexShrink: 0 }}>{tag.label}</Badge>
          <Text size="xs" c="dimmed" truncate="end">{tag.detail || '-'}</Text>
        </Group>
      );
    }, { defaultVisible: true, width: 160, title: (e) => e.reason }),
    col('ban', 'Ban', () => '', (e) => (
      <span onClick={(ev) => ev.stopPropagation()}>
        {e.client_ip && (
          <Tooltip label={canWrite ? `Ban ${e.client_ip} for 1h` : 'Read-only mode'} withArrow>
            <span>
              <ActionIcon size="sm" variant="subtle" color="red" disabled={!canWrite} onClick={() => onQuickBan(e.client_ip!)} aria-label={`Ban ${e.client_ip}`}>
                <IconBan size={15} />
              </ActionIcon>
            </span>
          </Tooltip>
        )}
      </span>
    ), { defaultVisible: true, width: 44, fixed: true }),
    col('rule', 'Rule', () => '', (e) => (
      <RuleActionsMenu asn={e.asn} userAgent={e.user_agent} path={e.path} disabled={!canWrite} onRule={(d) => onRule(d, e.route)} />
    ), { defaultVisible: true, width: 44, fixed: true }),
    col('method', 'Method', (e) => e.method ?? '', (e) => mono(e.method), { width: 80 }),
    col('status', 'Status', (e) => e.status_code ?? 0, (e) => (e.status_code ? <Badge size="xs" variant="light" color={e.status_code >= 500 ? 'red' : e.status_code >= 400 ? 'orange' : 'teal'}>{e.status_code}</Badge> : dash), { width: 80 }),
    col('latency', 'Latency', (e) => e.latency_ms ?? -1, (e) => (e.latency_ms !== undefined ? mono(`${e.latency_ms} ms`) : dash), { width: 90, align: 'right' }),
    col('size', 'Size', (e) => e.response_bytes ?? -1, (e) => (e.response_bytes ? mono(formatBytes(e.response_bytes)) : dash), { width: 90, align: 'right' }),
    col('content_type', 'Content-Type', (e) => e.content_type ?? '', (e) => mono(e.content_type), { width: 130, title: (e) => e.content_type }),
    col('browser', 'Browser', (e) => parseUserAgent(e.user_agent).browser, (e) => plain(parseUserAgent(e.user_agent).browser), { width: 120, title: (e) => parseUserAgent(e.user_agent).browser }),
    col('platform', 'Platform', (e) => parseUserAgent(e.user_agent).platform, (e) => plain(parseUserAgent(e.user_agent).platform), { width: 120, title: (e) => parseUserAgent(e.user_agent).platform }),
    col('user_agent', 'User-Agent', (e) => e.user_agent ?? '', (e) => plain(e.user_agent), { width: 220, title: (e) => e.user_agent }),
    col('referer', 'Referer', (e) => e.referer ?? '', (e) => mono(e.referer), { width: 200, title: (e) => e.referer }),
    col('ip', 'IP', (e) => e.client_ip ?? '', (e) => (e.client_ip ? <Code>{e.client_ip}</Code> : dash), { width: 130, title: (e) => e.client_ip }),
    col('prefix', 'Prefix', (e) => e.prefix ?? '', (e) => mono(e.prefix), { width: 130, title: (e) => e.prefix }),
    col('asn', 'ASN', (e) => e.asn ?? 0, (e) => mono(e.asn ? `AS${e.asn}` : undefined), { width: 90 }),
    col('asn_org', 'ASN org', (e) => e.asn_org ?? '', (e) => plain(e.asn_org), { width: 160, title: (e) => e.asn_org }),
    col('country', 'Country', (e) => e.country ?? '', (e) => plain(e.country), { width: 80 }),
    col('datacenter', 'Datacenter', (e) => Boolean(e.datacenter), (e) => (e.datacenter ? <Badge size="xs" variant="light" color="violet">Yes</Badge> : dash), { width: 90 }),
    col('route', 'Route', (e) => e.route ?? '', (e) => (
      <Group gap={4} wrap="nowrap">
        <Text size="xs" truncate="end">{e.route || '-'}</Text>
        {e.route && catchAllRoutes.includes(e.route) && <Badge size="xs" color="orange" variant="light" style={{ flexShrink: 0 }}>catch-all</Badge>}
      </Group>
    ), { width: 130, title: (e) => e.route }),
    col('ja4', 'JA4', (e) => e.ja4 ?? '', (e) => mono(e.ja4), { width: 200, title: (e) => e.ja4 }),
    col('score', 'Score', (e) => e.score, (e) => <Text size="xs" fw={600}>{e.score}</Text>, { width: 70, align: 'right' }),
    col('action', 'Action', (e) => e.action ?? '', (e) => (e.action ? <Badge size="xs" color={actionColor(e.action)} variant="outline">{e.action}</Badge> : dash), { width: 100 }),
    col('mode', 'Mode', (e) => e.mode ?? '', (e) => plain(e.mode === 'shadow' ? 'Watch' : e.mode === 'enforce' ? 'Enforce' : e.mode), { width: 90 }),
    col('token_id', 'Token ID', (e) => e.token_id ?? '', (e) => mono(e.token_id), { width: 130, title: (e) => e.token_id }),
    col('kind', 'Event kind', (e) => e.kind, (e) => <Badge size="xs" color={eventKindColor(e.kind)} variant="light">{e.kind}</Badge>, { width: 150 }),
  ];
}
