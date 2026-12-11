import { useCallback, useEffect, useState } from 'react';
import { Alert, Badge, Button, Card, Code, Group, Loader, SimpleGrid, Stack, Table, Text, Tooltip } from '@mantine/core';
import { notifications } from '@mantine/notifications';
import { IconRefresh, IconRobot, IconRoute, IconShieldCheck } from '@tabler/icons-react';
import { AgentProtocol, AgentSummary, SignatureAgentRow, api, formatAge } from '../api/client';
import { AegisConfig, WebBotAuthDirectoryConfig } from '../api/configTypes';
import { PageHeader } from '../components/PageHeader';
import { TRAFFIC_CLASSES, trafficMeta } from '../utils/traffic';
import { defaultWebBotAuth } from './protection/BotAuthPanel';

interface Props {
  isAdmin?: boolean;
  draft: AegisConfig | null;
  onChange: (fn: (c: AegisConfig) => void) => void;
  onOpenSites: () => void;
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

export function AgentsPage({ isAdmin = true, draft, onChange, onOpenSites, onOpenBotSignatures }: Props) {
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
                Nothing yet. On the Sites page, open your MCP or A2A site and set <strong>Endpoint type</strong>. Aegis then lists each method
                and tool here.
              </Text>
              <Button size="compact-sm" variant="light" onClick={onOpenSites}>
                Open Sites
              </Button>
            </Group>
          </Alert>
        ) : (
          <Table.ScrollContainer minWidth={720}>
            <Table verticalSpacing="xs" highlightOnHover>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Protocol</Table.Th>
                  <Table.Th>Method</Table.Th>
                  <Table.Th>Tool</Table.Th>
                  <Table.Th ta="right">Requests</Table.Th>
                  <Table.Th ta="right">Errors (5xx)</Table.Th>
                  <Table.Th ta="right">Refused (403/429)</Table.Th>
                  <Table.Th ta="right">Avg ms</Table.Th>
                  <Table.Th>Last seen</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {methods.map((m) => (
                  <Table.Tr key={`${m.protocol}|${m.method}|${m.tool ?? ''}`}>
                    <Table.Td>
                      <Badge size="sm" variant="light" color={protocolMeta(m.protocol).color}>
                        {protocolMeta(m.protocol).label}
                      </Badge>
                    </Table.Td>
                    <Table.Td>
                      <Code>{m.method}</Code>
                    </Table.Td>
                    <Table.Td>{m.tool ? <Code>{m.tool}</Code> : <Text c="dimmed" size="sm">-</Text>}</Table.Td>
                    <Table.Td ta="right">{m.requests.toLocaleString()}</Table.Td>
                    <Table.Td ta="right" c={m.errors > 0 ? 'red' : 'dimmed'}>{m.errors.toLocaleString()}</Table.Td>
                    <Table.Td ta="right" c={m.denied > 0 ? 'orange' : 'dimmed'}>{m.denied.toLocaleString()}</Table.Td>
                    <Table.Td ta="right">{m.avg_ms}</Table.Td>
                    <Table.Td>
                      <Text size="sm" c="dimmed">{when(m.last_seen)}</Text>
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </Table.ScrollContainer>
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
          <Table.ScrollContainer minWidth={720}>
            <Table verticalSpacing="xs" highlightOnHover>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Caller</Table.Th>
                  <Table.Th>Network</Table.Th>
                  <Table.Th>Signature-Agent</Table.Th>
                  <Table.Th ta="right">Requests</Table.Th>
                  <Table.Th ta="right">Refused</Table.Th>
                  <Table.Th>Last seen</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {callers.map((c) => (
                  <Table.Tr key={`${c.name}|${c.asn}`}>
                    <Table.Td>
                      <Group gap={6} wrap="nowrap">
                        <Code>{c.name}</Code>
                        {c.verified && (
                          <Badge size="xs" color="teal" variant="light" leftSection={<IconShieldCheck size={11} />}>
                            Verified
                          </Badge>
                        )}
                      </Group>
                    </Table.Td>
                    <Table.Td>
                      <Text size="sm">{c.asn ? `AS${c.asn} ${c.asn_org ?? ''}`.trim() : '-'}</Text>
                    </Table.Td>
                    <Table.Td>{c.signature_agent ? <Code>{c.signature_agent}</Code> : <Text c="dimmed" size="sm">-</Text>}</Table.Td>
                    <Table.Td ta="right">{c.requests.toLocaleString()}</Table.Td>
                    <Table.Td ta="right" c={c.denied > 0 ? 'orange' : 'dimmed'}>{c.denied.toLocaleString()}</Table.Td>
                    <Table.Td>
                      <Text size="sm" c="dimmed">{when(c.last_seen)}</Text>
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </Table.ScrollContainer>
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
