import { useCallback, useEffect, useState } from 'react';
import { Alert, Badge, Button, Code, Group, Loader, Table, Text, Tooltip } from '@mantine/core';
import { notifications } from '@mantine/notifications';
import { IconRefresh, IconRoute, IconShieldCheck } from '@tabler/icons-react';
import { AgentCallerRow, AgentMethodRow, AgentProtocol, AgentSummary, SignatureAgentRow, api, formatAge } from '../api/client';
import { DataTable, dataCol } from '../components/DataTable';
import { DecisionRequest, RowContextMenu, RuleActionsMenu } from '../components/RuleActionsMenu';
import type { ThrottleTarget } from '../utils/ruleActions';
import type { RuleDraft } from '../utils/ruleBuilder';
import { AegisConfig, WebBotAuthDirectoryConfig } from '../api/configTypes';
import { PageHeader } from '../components/PageHeader';
import { EmptyState, SectionCard, StatGrid, StatusBadge } from '../components/ui';
import { TRAFFIC_CLASSES, trafficMeta } from '../utils/traffic';
import { defaultWebBotAuth } from './protection/BotAuthPanel';

interface Props {
  isAdmin?: boolean;
  draft: AegisConfig | null;
  onChange: (fn: (c: AegisConfig) => void) => void;
  onOpenSites: () => void;
  canWrite?: boolean;
  onRuleAction?: (draft: RuleDraft) => void;
  onDecide?: (d: DecisionRequest) => void;
  onThrottle?: (target: ThrottleTarget) => void;
  onOpenBotSignatures: () => void;
}

const REFRESH_MS = 30_000;

const PROTOCOLS: { key: AgentProtocol; label: string; hint: string }[] = [
  { key: 'mcp', label: 'MCP', hint: 'Requests to routes marked as MCP servers.' },
  { key: 'a2a', label: 'A2A', hint: 'Requests to routes marked as A2A agents.' },
  { key: 'agent', label: 'Agent / API', hint: 'Requests to routes marked as generic agent or API endpoints.' },
  { key: 'discovery', label: 'Discovery', hint: 'Requests for agent discovery files (agent cards, llms.txt) across all routes.' },
];

const protocolMeta = (p: string) => PROTOCOLS.find((x) => x.key === p) ?? { key: p, label: p, hint: '' };

/** "https://chatgpt.com" becomes "chatgpt-com", a valid and readable directory name. */
export function slugFromOrigin(origin: string): string {
  const host = origin.replace(/^https?:\/\//i, '').replace(/\/.*$/, '');
  return host.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'bot';
}

function originOf(raw: string | undefined): string {
  if (!raw) return '';
  try {
    return new URL(raw).origin;
  } catch {
    return '';
  }
}

function alreadyConfigured(draft: AegisConfig | null, origin: string): boolean {
  return (draft?.web_bot_auth?.directories ?? []).some((d) => originOf(d.agent) === origin || originOf(d.url) === origin);
}

const dash = <Text size="xs" c="dimmed">-</Text>;
const mc = dataCol<AgentMethodRow>;
const methodColumns = [
  mc('protocol', 'Protocol', (m) => m.protocol, (m) => <Badge size="xs" variant="default">{protocolMeta(m.protocol).label}</Badge>, { defaultVisible: true, width: 90 }),
  mc('method', 'Method', (m) => m.method, (m) => <Code>{m.method}</Code>, { defaultVisible: true, width: 170, title: (m) => m.method }),
  mc('tool', 'Tool', (m) => m.tool ?? '', (m) => (m.tool ? <Code>{m.tool}</Code> : dash), { defaultVisible: true, width: 150, title: (m) => m.tool }),
  mc('requests', 'Requests', (m) => m.requests, (m) => <Text size="xs">{m.requests.toLocaleString()}</Text>, { defaultVisible: true, width: 80, align: 'right' }),
  mc('errors', 'Errors (5xx)', (m) => m.errors, (m) => <Text size="xs" c={m.errors > 0 ? 'red' : 'dimmed'}>{m.errors.toLocaleString()}</Text>, { defaultVisible: true, width: 90, align: 'right' }),
  mc('denied', 'Blocked (403/429)', (m) => m.denied, (m) => <Text size="xs" c={m.denied > 0 ? 'red' : 'dimmed'}>{m.denied.toLocaleString()}</Text>, { defaultVisible: true, width: 120, align: 'right' }),
  mc('avg_ms', 'Avg ms', (m) => m.avg_ms, (m) => <Text size="xs">{m.avg_ms}</Text>, { defaultVisible: true, width: 70, align: 'right' }),
  mc('last_seen', 'Last seen', (m) => m.last_seen, (m) => <Text size="xs" c="dimmed">{formatAge(m.last_seen)}</Text>, { defaultVisible: true, width: 100 }),
];

const cc = dataCol<AgentCallerRow>;
const callerColumns = (canWrite: boolean, onRule?: (draft: RuleDraft) => void, onThrottle?: (target: ThrottleTarget) => void, onDecide?: (d: DecisionRequest) => void) => [
  cc('name', 'Caller', (c) => c.name, (c) => (
    <Group gap={6} wrap="nowrap">
      <Code>{c.name}</Code>
      {c.verified && (
        <Badge size="xs" color="teal" variant="light" leftSection={<IconShieldCheck size={11} />} className="aegis-no-shrink">
          Verified
        </Badge>
      )}
    </Group>
  ), { defaultVisible: true, width: 190, title: (c) => c.name }),
  cc('network', 'Network', (c) => (c.asn ? `AS${c.asn} ${c.asn_org ?? ''}`.trim() : ''), (c) => <Text size="xs">{c.asn ? `AS${c.asn} ${c.asn_org ?? ''}`.trim() : '-'}</Text>, { defaultVisible: true, width: 190, title: (c) => (c.asn ? `AS${c.asn} ${c.asn_org ?? ''}`.trim() : undefined) }),
  cc('signature_agent', 'Signature-Agent', (c) => c.signature_agent ?? '', (c) => (c.signature_agent ? <Code>{c.signature_agent}</Code> : dash), { defaultVisible: true, width: 180, title: (c) => c.signature_agent }),
  cc('requests', 'Requests', (c) => c.requests, (c) => <Text size="xs">{c.requests.toLocaleString()}</Text>, { defaultVisible: true, width: 80, align: 'right' }),
  cc('denied', 'Blocked', (c) => c.denied, (c) => <Text size="xs" c={c.denied > 0 ? 'red' : 'dimmed'}>{c.denied.toLocaleString()}</Text>, { defaultVisible: true, width: 80, align: 'right' }),
  cc('last_seen', 'Last seen', (c) => c.last_seen, (c) => <Text size="xs" c="dimmed">{formatAge(c.last_seen)}</Text>, { defaultVisible: true, width: 100 }),
  cc('rule', 'Rule', () => '', (c) => (onRule ? <RuleActionsMenu asn={c.asn} verifiedCaller={c.verified ? c.name : undefined} userAgent={c.verified ? undefined : c.name} disabled={!canWrite} onRule={onRule} onDecide={onDecide} onThrottle={onThrottle} /> : null), { defaultVisible: true, width: 58, fixed: true, pinRight: true }),
  cc('verified', 'Verified', (c) => c.verified, (c) => (c.verified ? <StatusBadge size="xs" tone="allow">Yes</StatusBadge> : dash), { width: 80 }),
  cc('asn', 'ASN', (c) => c.asn, (c) => <Text size="xs" ff="monospace">{c.asn ? `AS${c.asn}` : '-'}</Text>, { width: 90 }),
  cc('asn_org', 'ASN org', (c) => c.asn_org ?? '', (c) => <Text size="xs">{c.asn_org || '-'}</Text>, { width: 160, title: (c) => c.asn_org }),
];

export function AgentsPage({ isAdmin = true, draft, onChange, onOpenSites, onOpenBotSignatures, canWrite = true, onRuleAction, onDecide, onThrottle }: Props) {
  const [summary, setSummary] = useState<AgentSummary | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [ctxMenu, setCtxMenu] = useState<{ x: number; y: number; caller: AgentCallerRow } | null>(null);

  const load = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.getAgentsSummary(signal);
      if (!signal?.aborted) setSummary(res);
    } catch (err) {
      if (signal?.aborted || (err instanceof DOMException && err.name === 'AbortError')) return;
      setError(err instanceof Error ? err.message : 'Failed to load traffic activity');
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void load(controller.signal);
    const timer = window.setInterval(() => {
      if (document.visibilityState === 'visible') void load(controller.signal);
    }, REFRESH_MS);
    return () => {
      controller.abort();
      window.clearInterval(timer);
    };
  }, [load]);

  const trustDirectory = (row: SignatureAgentRow) => {
    const base = slugFromOrigin(row.agent);
    onChange((c) => {
      if (!c.web_bot_auth) c.web_bot_auth = defaultWebBotAuth();
      const w = c.web_bot_auth;
      w.enabled = true;
      const dirs = (w.directories ??= []);
      let name = base;
      for (let n = 2; dirs.some((d) => d.name === name); n++) name = `${base}-${n}`;
      const entry: WebBotAuthDirectoryConfig = {
        name,
        url: `${row.agent}/.well-known/http-message-signatures-directory`,
        action: 'allow',
        refresh_interval: '1h',
      };
      dirs.push(entry);
    });
    notifications.show({
      color: 'blue',
      title: 'Added to draft',
      message: 'Review it on Protection → Bot signatures, then click Save & Apply.',
    });
    onOpenBotSignatures();
  };

  const order = Object.keys(TRAFFIC_CLASSES);
  const traffic = (summary?.traffic ?? [])
    .filter((t) => t.requests > 0)
    .sort((a, b) => b.requests - a.requests || order.indexOf(a.class) - order.indexOf(b.class));
  const totalTraffic = traffic.reduce((n, t) => n + t.requests, 0);
  const methods = summary?.methods ?? [];
  const callers = summary?.callers ?? [];
  const sightings = summary?.signature_agents ?? [];

  return (
    <div className="aegis-page">
      <PageHeader
        title="Traffic & agents"
        description={
          summary
            ? `In-memory breakdown since ${new Date(summary.since).toLocaleString()} (resets on restart).`
            : 'Breakdown of browsers, crawlers, AI agents, and MCP/A2A endpoints.'
        }
        rightSection={
          <Button variant="default" size="xs" leftSection={loading ? <Loader size={12} /> : <IconRefresh size={14} />} onClick={() => void load()}>
            Refresh
          </Button>
        }
      />

      {error && (
        <Alert color="red" title="Could not load traffic breakdown">
          {error}
        </Alert>
      )}

      <StatGrid
        items={PROTOCOLS.map((p) => ({
          label: p.label,
          value: (summary?.protocols[p.key] ?? 0).toLocaleString(),
          hint: 'requests',
          tooltip: p.hint,
        }))}
      />

      <SectionCard
        title="Traffic by client type"
        description="Classified from the User-Agent header. Verified counts only requests backed by a valid bot signature or published crawler IP range."
        flush
      >
        {traffic.length === 0 ? (
          <EmptyState title="No requests recorded yet" />
        ) : (
          <div className="aegis-table-wrap">
            <Table highlightOnHover>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Client type</Table.Th>
                  <Table.Th ta="right">Requests</Table.Th>
                  <Table.Th ta="right">Share</Table.Th>
                  <Table.Th ta="right">Verified</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {traffic.map((t) => (
                  <Table.Tr key={t.class}>
                    <Table.Td>
                      <Tooltip label={trafficMeta(t.class).tip} withArrow multiline w={260}>
                        <Badge size="sm" variant="light" color={trafficMeta(t.class).color}>
                          {trafficMeta(t.class).label}
                        </Badge>
                      </Tooltip>
                    </Table.Td>
                    <Table.Td ta="right">{t.requests.toLocaleString()}</Table.Td>
                    <Table.Td ta="right" c="dimmed">
                      {totalTraffic > 0 ? `${((t.requests / totalTraffic) * 100).toFixed(1)}%` : '-'}
                    </Table.Td>
                    <Table.Td ta="right" c={t.verified > 0 ? 'teal' : 'dimmed'}>
                      {t.verified.toLocaleString()}
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </div>
        )}
      </SectionCard>

      <SectionCard
        title="Agent methods & tools"
        description="Tracks MCP and A2A methods and tool calls on routes configured with an agent endpoint type."
      >
        {methods.length === 0 ? (
          <Alert color="blue" variant="light" icon={<IconRoute size={16} />}>
            <Group justify="space-between" wrap="wrap" gap="xs">
              <Text size="xs">
                No agent calls recorded yet. Set <strong>Endpoint type</strong> on your MCP or A2A route on the Routes page to track methods and tools here.
              </Text>
              <Button size="compact-xs" variant="default" onClick={onOpenSites}>
                Open Routes
              </Button>
            </Group>
          </Alert>
        ) : (
          <DataTable
            id="agent-methods"
            data={methods}
            columns={methodColumns}
            getRowId={(m) => `${m.protocol}|${m.method}|${m.tool ?? ''}`}
            toolbar={
              <Text size="xs" c="dimmed">
                {methods.length} {methods.length === 1 ? 'method' : 'methods'} observed
              </Text>
            }
          />
        )}
      </SectionCard>

      <SectionCard title="Agent callers" description="Clients calling your MCP, A2A, or agent routes. Right-click any row for quick actions.">
        {callers.length === 0 ? (
          <EmptyState title="No agent callers seen yet" />
        ) : (
          <DataTable
            id="agent-callers"
            data={callers}
            columns={callerColumns(canWrite, onRuleAction, onThrottle, onDecide)}
            getRowId={(c) => `${c.name}|${c.asn}`}
            onRowContextMenu={onRuleAction ? (caller, me) => setCtxMenu({ x: me.clientX, y: me.clientY, caller }) : undefined}
            toolbar={
              <Text size="xs" c="dimmed">
                {callers.length} {callers.length === 1 ? 'caller' : 'callers'} observed
              </Text>
            }
          />
        )}
      </SectionCard>
      {ctxMenu && onRuleAction && (
        <RowContextMenu
          x={ctxMenu.x}
          y={ctxMenu.y}
          subject={{
            asn: ctxMenu.caller.asn,
            verifiedCaller: ctxMenu.caller.verified ? ctxMenu.caller.name : undefined,
            userAgent: ctxMenu.caller.verified ? undefined : ctxMenu.caller.name,
          }}
          canWrite={canWrite}
          onClose={() => setCtxMenu(null)}
          onRule={onRuleAction}
          onDecide={onDecide}
          onThrottle={onThrottle}
        />
      )}

      <SectionCard
        title="Signed bots seen"
        description="Origins sent in Signature-Agent headers. A bot is only marked verified once its signature validates against a directory you trust."
        flush
      >
        {sightings.length === 0 ? (
          <EmptyState title="No signed bots seen yet" description="Requests carrying a Web Bot Auth Signature-Agent header will appear here." />
        ) : (
          <div className="aegis-table-wrap">
            <Table highlightOnHover>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Origin</Table.Th>
                  <Table.Th>Status</Table.Th>
                  <Table.Th ta="right">Verified</Table.Th>
                  <Table.Th ta="right">Unverified</Table.Th>
                  <Table.Th>First seen</Table.Th>
                  <Table.Th>Last seen</Table.Th>
                  <Table.Th>Action</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {sightings.map((s) => {
                  const inDraft = !s.trusted && alreadyConfigured(draft, s.agent);
                  return (
                    <Table.Tr key={s.agent}>
                      <Table.Td>
                        <Code>{s.agent}</Code>
                      </Table.Td>
                      <Table.Td>
                        <StatusBadge size="xs" tone={s.trusted ? 'allow' : 'neutral'}>
                          {s.trusted ? 'Trusted' : 'Not trusted'}
                        </StatusBadge>
                      </Table.Td>
                      <Table.Td ta="right">{s.verified.toLocaleString()}</Table.Td>
                      <Table.Td ta="right">{s.unverified.toLocaleString()}</Table.Td>
                      <Table.Td>
                        <Text size="xs" c="dimmed">{formatAge(s.first_seen)}</Text>
                      </Table.Td>
                      <Table.Td>
                        <Text size="xs" c="dimmed">{formatAge(s.last_seen)}</Text>
                      </Table.Td>
                      <Table.Td>
                        {!s.trusted && (
                          <Tooltip
                            withArrow
                            multiline
                            w={260}
                            label={
                              !isAdmin
                                ? 'Admin permission required to edit settings.'
                                : inDraft
                                  ? 'Already added to draft. Save & Apply on Protection → Bot signatures.'
                                  : 'Adds this bot directory to your draft and enables signature verification. Nothing changes until you Save & Apply.'
                            }
                          >
                            <span>
                              <Button size="compact-xs" variant="default" disabled={!isAdmin || inDraft || !draft} onClick={() => trustDirectory(s)}>
                                Trust directory
                              </Button>
                            </span>
                          </Tooltip>
                        )}
                      </Table.Td>
                    </Table.Tr>
                  );
                })}
              </Table.Tbody>
            </Table>
          </div>
        )}
      </SectionCard>
    </div>
  );
}
