import { useCallback, useEffect, useState } from 'react';
import { Alert, Badge, Button, Card, Code, Group, Loader, SimpleGrid, Stack, Table, Text, Tooltip } from '@mantine/core';
import { notifications } from '@mantine/notifications';
import { IconRefresh, IconRobot, IconRoute, IconShieldCheck } from '@tabler/icons-react';
import { AgentCallerRow, AgentMethodRow, AgentProtocol, AgentSummary, SignatureAgentRow, api, formatAge } from '../api/client';
import { DataTable, dataCol } from '../components/DataTable';
import { RuleActionsMenu } from '../components/RuleActionsMenu';
import type { RuleDraft } from '../utils/ruleBuilder';
import { AegisConfig, WebBotAuthDirectoryConfig } from '../api/configTypes';
import { PageHeader } from '../components/PageHeader';
import { TRAFFIC_CLASSES, trafficMeta } from '../utils/traffic';
import { defaultWebBotAuth } from './protection/BotAuthPanel';

interface Props {
  isAdmin?: boolean;
  draft: AegisConfig | null;
  onChange: (fn: (c: AegisConfig) => void) => void;
  onOpenSites: () => void;
  canWrite?: boolean;
  onRuleAction?: (draft: RuleDraft) => void;
  onOpenBotSignatures: () => void;
}

const REFRESH_MS = 30_000;

const PROTOCOLS: { key: AgentProtocol; label: string; color: string; hint: string }[] = [
  { key: 'mcp', label: 'MCP', color: 'grape', hint: 'Requests to sites marked as an MCP server.' },
  { key: 'a2a', label: 'A2A', color: 'cyan', hint: 'Requests to sites marked as an A2A agent.' },
  { key: 'agent', label: 'Agent', color: 'indigo', hint: 'Requests to sites marked as a generic agent or API.' },
  { key: 'discovery', label: 'Discovery', color: 'gray', hint: 'Requests for agent discovery files (agent cards, llms.txt) on any site.' },
];

const protocolMeta = (p: string) => PROTOCOLS.find((x) => x.key === p) ?? { key: p, label: p, color: 'gray', hint: '' };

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

/** True when a configured directory already covers this Signature-Agent origin. */
function alreadyConfigured(draft: AegisConfig | null, origin: string): boolean {
  return (draft?.web_bot_auth?.directories ?? []).some((d) => originOf(d.agent) === origin || originOf(d.url) === origin);
}

function when(iso: string): string {
  return formatAge(iso);
}

const dash = <Text size="xs" c="dimmed">-</Text>;
const mc = dataCol<AgentMethodRow>;
const methodColumns = [
  mc('protocol', 'Protocol', (m) => m.protocol, (m) => <Badge size="xs" variant="light" color={protocolMeta(m.protocol).color}>{protocolMeta(m.protocol).label}</Badge>, { defaultVisible: true, width: 90 }),
  mc('method', 'Method', (m) => m.method, (m) => <Code>{m.method}</Code>, { defaultVisible: true, width: 170, title: (m) => m.method }),
  mc('tool', 'Tool', (m) => m.tool ?? '', (m) => (m.tool ? <Code>{m.tool}</Code> : dash), { defaultVisible: true, width: 150, title: (m) => m.tool }),
  mc('requests', 'Requests', (m) => m.requests, (m) => <Text size="xs">{m.requests.toLocaleString()}</Text>, { defaultVisible: true, width: 80, align: 'right' }),
  mc('errors', 'Errors (5xx)', (m) => m.errors, (m) => <Text size="xs" c={m.errors > 0 ? 'red' : 'dimmed'}>{m.errors.toLocaleString()}</Text>, { defaultVisible: true, width: 90, align: 'right' }),
  mc('denied', 'Refused (403/429)', (m) => m.denied, (m) => <Text size="xs" c={m.denied > 0 ? 'orange' : 'dimmed'}>{m.denied.toLocaleString()}</Text>, { defaultVisible: true, width: 120, align: 'right' }),
  mc('avg_ms', 'Avg ms', (m) => m.avg_ms, (m) => <Text size="xs">{m.avg_ms}</Text>, { defaultVisible: true, width: 70, align: 'right' }),
  mc('last_seen', 'Last seen', (m) => m.last_seen, (m) => <Text size="xs" c="dimmed">{when(m.last_seen)}</Text>, { defaultVisible: true, width: 100 }),
];

const cc = dataCol<AgentCallerRow>;
const callerColumns = (canWrite: boolean, onRule?: (draft: RuleDraft) => void) => [
  cc('name', 'Caller', (c) => c.name, (c) => (
    <Group gap={6} wrap="nowrap">
      <Code>{c.name}</Code>
      {c.verified && <Badge size="xs" color="teal" variant="light" leftSection={<IconShieldCheck size={11} />} style={{ flexShrink: 0 }}>Verified</Badge>}
    </Group>
  ), { defaultVisible: true, width: 190, title: (c) => c.name }),
  cc('network', 'Network', (c) => (c.asn ? `AS${c.asn} ${c.asn_org ?? ''}`.trim() : ''), (c) => <Text size="xs">{c.asn ? `AS${c.asn} ${c.asn_org ?? ''}`.trim() : '-'}</Text>, { defaultVisible: true, width: 190, title: (c) => (c.asn ? `AS${c.asn} ${c.asn_org ?? ''}`.trim() : undefined) }),
  cc('signature_agent', 'Signature-Agent', (c) => c.signature_agent ?? '', (c) => (c.signature_agent ? <Code>{c.signature_agent}</Code> : dash), { defaultVisible: true, width: 180, title: (c) => c.signature_agent }),
  cc('requests', 'Requests', (c) => c.requests, (c) => <Text size="xs">{c.requests.toLocaleString()}</Text>, { defaultVisible: true, width: 80, align: 'right' }),
  cc('denied', 'Refused', (c) => c.denied, (c) => <Text size="xs" c={c.denied > 0 ? 'orange' : 'dimmed'}>{c.denied.toLocaleString()}</Text>, { defaultVisible: true, width: 80, align: 'right' }),
  cc('last_seen', 'Last seen', (c) => c.last_seen, (c) => <Text size="xs" c="dimmed">{when(c.last_seen)}</Text>, { defaultVisible: true, width: 100 }),
  cc('rule', 'Rule', () => '', (c) => (onRule ? <RuleActionsMenu asn={c.asn} disabled={!canWrite} onRule={onRule} /> : null), { defaultVisible: true, width: 44, fixed: true, pinRight: true }),
  cc('verified', 'Verified', (c) => c.verified, (c) => (c.verified ? <Badge size="xs" color="teal" variant="light">Yes</Badge> : dash), { width: 80 }),
  cc('asn', 'ASN', (c) => c.asn, (c) => <Text size="xs" ff="monospace">{c.asn ? `AS${c.asn}` : '-'}</Text>, { width: 90 }),
  cc('asn_org', 'ASN org', (c) => c.asn_org ?? '', (c) => <Text size="xs">{c.asn_org || '-'}</Text>, { width: 160, title: (c) => c.asn_org }),
];

export function AgentsPage({ isAdmin = true, draft, onChange, onOpenSites, onOpenBotSignatures, canWrite = true, onRuleAction }: Props) {
  const [summary, setSummary] = useState<AgentSummary | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.getAgentsSummary(signal);
      if (!signal?.aborted) setSummary(res);
    } catch (err) {
      if (signal?.aborted || (err instanceof DOMException && err.name === 'AbortError')) return;
      setError(err instanceof Error ? err.message : 'Failed to load agent activity');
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
      color: 'indigo',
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
    <Stack gap="md">
      <PageHeader
        title="Traffic & agents"
        description={summary ? `All requests since ${new Date(summary.since).toLocaleString()} (kept in memory, resets when Aegis restarts).` : 'What kinds of clients visit your sites, including AI agents and MCP or A2A clients.'}
        rightSection={
          <Button variant="light" size="xs" leftSection={loading ? <Loader size={12} /> : <IconRefresh size={14} />} onClick={() => void load()}>
            Refresh
          </Button>
        }
      />

      {error && (
        <Alert color="red" title="Could not load agent activity">
          {error}
        </Alert>
      )}

      <Card withBorder padding="md" radius="md">
        <Text fw={600} mb={2}>
          Traffic by type
        </Text>
        <Text size="xs" c="dimmed" mb="xs">
          Every request is labeled by what it looks like. Labels come from the User-Agent, which anyone can claim; <em>verified</em> counts
          the ones a bot signature or the crawler&apos;s published addresses also backed up.
        </Text>
        <Table.ScrollContainer minWidth={420}>
          <Table verticalSpacing={4} highlightOnHover>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Type</Table.Th>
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
              {traffic.length === 0 && (
                <Table.Tr>
                  <Table.Td colSpan={4}>
                    <Text size="sm" c="dimmed">No requests yet.</Text>
                  </Table.Td>
                </Table.Tr>
              )}
            </Table.Tbody>
          </Table>
        </Table.ScrollContainer>
      </Card>

      <SimpleGrid cols={{ base: 2, md: 4 }} spacing="sm">
        {PROTOCOLS.map((p) => (
          <Tooltip key={p.key} label={p.hint} withArrow>
            <Card withBorder padding="sm" radius="md">
              <Text size="xs" c="dimmed" fw={600} tt="uppercase">
                {p.label}
              </Text>
              <Text size="xl" fw={700}>
                {(summary?.protocols[p.key] ?? 0).toLocaleString()}
              </Text>
              <Text size="xs" c="dimmed">
                requests
              </Text>
            </Card>
          </Tooltip>
        ))}
      </SimpleGrid>

      <Card withBorder padding="md" radius="md">
        <Text fw={600} mb="xs">
          Methods &amp; tools
        </Text>
        {methods.length === 0 ? (
          <Alert color="blue" variant="light" icon={<IconRoute size={16} />}>
            <Group justify="space-between" wrap="wrap" gap="xs">
              <Text size="sm">
                Nothing yet. On the Routes page, open your MCP or A2A route and set <strong>Endpoint type</strong>. Aegis then lists each method
                and tool here.
              </Text>
              <Button size="compact-sm" variant="light" onClick={onOpenSites}>
                Open Routes
              </Button>
            </Group>
          </Alert>
        ) : (
          <DataTable id="agent-methods" data={methods} columns={methodColumns} getRowId={(m) => `${m.protocol}|${m.method}|${m.tool ?? ''}`} />
        )}
      </Card>

      <Card withBorder padding="md" radius="md">
        <Text fw={600} mb="xs">
          Callers
        </Text>
        {callers.length === 0 ? (
          <Text size="sm" c="dimmed">
            No agent callers seen yet.
          </Text>
        ) : (
          <DataTable id="agent-callers" data={callers} columns={callerColumns(canWrite, onRuleAction)} getRowId={(c) => `${c.name}|${c.asn}`} />
        )}
      </Card>

      <Card withBorder padding="md" radius="md">
        <Group gap="xs" mb={2}>
          <IconRobot size={18} />
          <Text fw={600}>Signed bots seen</Text>
        </Group>
        <Text size="xs" c="dimmed" mb="xs">
          Addresses sent in a <Code>Signature-Agent</Code> header. Anyone can send one, so a bot is only <em>verified</em> once its
          signature checks out against a directory you trust. Aegis never fetches these addresses by itself.
        </Text>
        {sightings.length === 0 ? (
          <Text size="sm" c="dimmed">
            No bots have sent a Web Bot Auth Signature-Agent header yet.
          </Text>
        ) : (
          <Table.ScrollContainer minWidth={720}>
            <Table verticalSpacing="xs" highlightOnHover>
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
                        <Badge size="sm" variant="light" color={s.trusted ? 'teal' : 'gray'}>
                          {s.trusted ? 'Trusted' : 'Not trusted'}
                        </Badge>
                      </Table.Td>
                      <Table.Td ta="right">{s.verified.toLocaleString()}</Table.Td>
                      <Table.Td ta="right">{s.unverified.toLocaleString()}</Table.Td>
                      <Table.Td>
                        <Text size="sm" c="dimmed">{when(s.first_seen)}</Text>
                      </Table.Td>
                      <Table.Td>
                        <Text size="sm" c="dimmed">{when(s.last_seen)}</Text>
                      </Table.Td>
                      <Table.Td>
                        {s.trusted ? null : (
                          <Tooltip
                            withArrow
                            multiline
                            w={260}
                            label={
                              !isAdmin
                                ? 'Only an admin can change settings.'
                                : inDraft
                                  ? 'Already in your draft. Save & Apply it on Protection → Bot signatures.'
                                  : 'Adds this bot\'s key directory to your draft and turns on signature checking. Nothing changes until you Save & Apply.'
                            }
                          >
                            <span>
                              <Button size="compact-xs" variant="light" disabled={!isAdmin || inDraft || !draft} onClick={() => trustDirectory(s)}>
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
          </Table.ScrollContainer>
        )}
      </Card>
    </Stack>
  );
}
