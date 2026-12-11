import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Alert,
  Badge,
  Button,
  Card,
  Code,
  Collapse,
  Divider,
  Drawer,
  Group,
  Loader,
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
  IconActivity,
  IconAlertTriangle,
  IconCheck,
  IconChevronDown,
  IconChevronRight,
  IconCloud,
  IconPlus,
  IconRefresh,
  IconRoute,
  IconSearch,
  IconWorldCheck,
} from '@tabler/icons-react';
import {
  DomainGroup,
  DomainHostname,
  DomainStatus,
  DomainsReport,
  SiteCheck,
  api,
  formatAge,
} from '../api/client';
import { PageHeader } from '../components/PageHeader';
import { plainHostname } from '../utils/input';

interface Props {
  isAdmin?: boolean;
  onOpenSite: (routeName: string) => void;
  onAddSiteForHost: (host: string, domain?: string) => void;
  onOpenSiteEvents: (routeName: string) => void;
}

type WindowKey = '24h' | '7d' | '30d';

const WINDOW_MS: Record<WindowKey, number> = {
  '24h': 24 * 60 * 60 * 1000,
  '7d': 7 * 24 * 60 * 60 * 1000,
  '30d': 30 * 24 * 60 * 60 * 1000,
};

const STATUS_META: Record<DomainStatus, { label: string; color: string; tip: string }> = {
  unmatched: {
    label: 'Not reaching any site',
    color: 'red',
    tip: 'Visits arrived for this hostname, but no site matched it (Aegis returned 404). Counted since Aegis started.',
  },
  catch_all: {
    label: 'Landing on the catch-all',
    color: 'orange',
    tip: 'Visits arrived for this hostname, and only the catch-all site matched them.',
  },
  not_set_up: {
    label: 'In Cloudflare, not set up',
    color: 'yellow',
    tip: 'Named in your Cloudflare settings, but no Aegis site lists it yet.',
  },
  no_traffic: {
    label: 'No visits yet',
    color: 'gray',
    tip: 'A site lists this hostname, but no visits arrived in the selected time window.',
  },
  watch_only: {
    label: 'Watch-only',
    color: 'yellow',
    tip: 'A site lists this hostname and visits are arriving, in watch-only (shadow) mode.',
  },
  protected: {
    label: 'Protected',
    color: 'teal',
    tip: 'A site lists this hostname in enforce mode and visits are arriving.',
  },
};

const STATUS_FILTER_OPTIONS = [
  { value: 'all', label: 'All statuses' },
  { value: 'attention', label: 'Needs attention' },
  { value: 'unmatched', label: STATUS_META.unmatched.label },
  { value: 'catch_all', label: STATUS_META.catch_all.label },
  { value: 'not_set_up', label: STATUS_META.not_set_up.label },
  { value: 'no_traffic', label: STATUS_META.no_traffic.label },
  { value: 'watch_only', label: STATUS_META.watch_only.label },
  { value: 'protected', label: STATUS_META.protected.label },
];

function isAttention(status: DomainStatus): boolean {
  return status === 'unmatched' || status === 'catch_all' || status === 'not_set_up';
}

function suggestedHostsLabel(host: string, domain?: string): string {
  const clean = host.trim().toLowerCase();
  if (!clean) return '';
  if (clean.startsWith('www.')) {
    const bare = clean.slice(4);
    return bare ? `${bare}, ${clean}` : clean;
  }
  if ((domain && clean === domain) || (!domain && clean.split('.').length === 2)) {
    return `${clean}, www.${clean}`;
  }
  return clean;
}

interface SetupTarget {
  host: string;
  domain: string;
  status: DomainStatus;
  cloudflare: boolean;
  catchAll?: string;
}

export function DomainsPage({ isAdmin = true, onOpenSite, onAddSiteForHost, onOpenSiteEvents }: Props) {
  const [windowKey, setWindowKey] = useState<WindowKey>('7d');
  const [report, setReport] = useState<DomainsReport | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [query, setQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [showOddHosts, setShowOddHosts] = useState(false);

  const [checkingHost, setCheckingHost] = useState<string | null>(null);
  const [checkResult, setCheckResult] = useState<SiteCheck | null>(null);
  const [setupTarget, setSetupTarget] = useState<SetupTarget | null>(null);

  const loadDomains = useCallback(async (win: WindowKey, signal?: AbortSignal) => {
    setLoading(true);
    setError(null);
    try {
      const now = new Date();
      const since = new Date(now.getTime() - WINDOW_MS[win]).toISOString();
      const res = await api.getDomains({ since, until: now.toISOString() }, signal);
      if (!signal?.aborted) setReport(res);
    } catch (err) {
      if (signal?.aborted || (err instanceof DOMException && err.name === 'AbortError')) return;
      setError(err instanceof Error ? err.message : 'Failed to load domains report');
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void loadDomains(windowKey, controller.signal);
    return () => controller.abort();
  }, [windowKey, loadDomains]);

  const handleCheckHost = async (host: string) => {
    setCheckingHost(host);
    setCheckResult(null);
    try {
      const res = await api.checkSite(host);
      setCheckResult(res);
    } catch (err) {
      setCheckResult({
        host,
        route: '',
        url: '',
        behind_aegis: false,
        answered_by_aegis: false,
        this_instance: false,
        problems: [err instanceof Error ? err.message : 'Check failed'],
      });
    } finally {
      setCheckingHost(null);
    }
  };

  const summary = useMemo(() => {
    let attention = 0;
    let protectedCount = 0;
    let watchOnly = 0;
    let noTraffic = 0;
    for (const d of report?.domains ?? []) {
      if (d.domain === '') continue; // exclude direct IPs/scanners from top KPIs
      if (d.hostnames.length === 0 && isAttention(d.status)) {
        attention++;
        continue;
      }
      for (const h of d.hostnames) {
        if (isAttention(h.status)) attention++;
        else if (h.status === 'protected') protectedCount++;
        else if (h.status === 'watch_only') watchOnly++;
        else if (h.status === 'no_traffic') noTraffic++;
      }
    }
    return { attention, protectedCount, watchOnly, noTraffic };
  }, [report]);

  const { realDomains, oddGroup } = useMemo(() => {
    const q = query.trim().toLowerCase();
    const matchesStatus = (s: DomainStatus) => {
      if (statusFilter === 'all') return true;
      if (statusFilter === 'attention') return isAttention(s);
      return s === statusFilter;
    };

    const filterGroup = (g: DomainGroup): DomainGroup | null => {
      const domainMatchesQuery = !q || g.domain.toLowerCase().includes(q);
      if (g.hostnames.length === 0) {
        return domainMatchesQuery && matchesStatus(g.status) ? g : null;
      }
      const hostnames = g.hostnames.filter((h) => {
        if (!matchesStatus(h.status)) return false;
        if (!q || domainMatchesQuery) return true;
        return h.host.toLowerCase().includes(q) || (h.site ?? '').toLowerCase().includes(q);
      });
      if (hostnames.length === 0) return null;
      return { ...g, hostnames };
    };

    const real: DomainGroup[] = [];
    let odd: DomainGroup | null = null;
    for (const g of report?.domains ?? []) {
      const filtered = filterGroup(g);
      if (!filtered) continue;
      if (g.domain === '') odd = filtered;
      else real.push(filtered);
    }
    return { realDomains: real, oddGroup: odd };
  }, [report, query, statusFilter]);

  const renderHostTable = (group: DomainGroup) => (
    <Table.ScrollContainer minWidth={720}>
      <Table striped highlightOnHover verticalSpacing="xs" horizontalSpacing="xs">
        <Table.Thead>
          <Table.Tr>
            <Table.Th>Hostname</Table.Th>
            <Table.Th>Site</Table.Th>
            <Table.Th>Status</Table.Th>
            <Table.Th>Requests</Table.Th>
            <Table.Th>Challenged / Blocked</Table.Th>
            <Table.Th>Last seen</Table.Th>
            <Table.Th w={170}>Actions</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {group.hostnames.map((h: DomainHostname) => {
            const meta = STATUS_META[h.status];
            // No setup is offered for a made-up Host that is not a hostname at all.
            const needsSetup = isAttention(h.status) && group.domain !== '' && plainHostname(h.host) !== '';
            return (
              <Table.Tr key={h.host}>
                <Table.Td>
                  <Code>{h.host}</Code>
                </Table.Td>
                <Table.Td style={{ whiteSpace: 'nowrap' }}>
                  {h.site ? (
                    <Group gap={6} wrap="nowrap">
                      <Button
                        size="compact-xs"
                        variant="subtle"
                        px={4}
                        leftSection={<IconRoute size={12} />}
                        onClick={() => onOpenSite(h.site!)}
                      >
                        {h.site}
                      </Button>
                      {h.status === 'catch_all' && (
                        <Badge size="xs" color="orange" variant="light">
                          catch-all
                        </Badge>
                      )}
                    </Group>
                  ) : (
                    <Text size="xs" c="dimmed">
                      None
                    </Text>
                  )}
                </Table.Td>
                <Table.Td style={{ whiteSpace: 'nowrap' }}>
                  <Tooltip label={meta.tip} multiline w={280} withArrow>
                    <Badge size="xs" variant="light" color={meta.color} style={{ cursor: 'help', minWidth: 'max-content' }}>
                      {meta.label}
                    </Badge>
                  </Tooltip>
                </Table.Td>
                <Table.Td style={{ whiteSpace: 'nowrap' }}>
                  <Text size="xs" fw={h.requests > 0 ? 600 : 400} c={h.requests > 0 ? undefined : 'dimmed'}>
                    {h.requests.toLocaleString()}
                  </Text>
                </Table.Td>
                <Table.Td style={{ whiteSpace: 'nowrap' }}>
                  <Group gap={4} wrap="nowrap">
                    <Text size="xs" c={h.challenged > 0 ? 'orange' : 'dimmed'}>
                      {h.challenged.toLocaleString()}
                    </Text>
                    <Text size="xs" c="dimmed">
                      /
                    </Text>
                    <Text size="xs" c={h.blocked > 0 ? 'red' : 'dimmed'}>
                      {h.blocked.toLocaleString()}
                    </Text>
                  </Group>
                </Table.Td>
                <Table.Td style={{ whiteSpace: 'nowrap' }}>
                  <Text size="xs" c="dimmed">
                    {h.last_seen ? formatAge(h.last_seen) : 'none in window'}
                  </Text>
                </Table.Td>
                <Table.Td style={{ whiteSpace: 'nowrap' }}>
                  <Group gap={4} wrap="nowrap">
                    {needsSetup ? (
                      <Button
                        size="compact-xs"
                        variant="light"
                        color={h.status === 'unmatched' ? 'red' : 'orange'}
                        disabled={!isAdmin}
                        leftSection={<IconPlus size={12} />}
                        onClick={() =>
                          setSetupTarget({
                            host: plainHostname(h.host),
                            domain: group.domain,
                            status: h.status,
                            cloudflare: group.cloudflare,
                            catchAll: report?.catch_all,
                          })
                        }
                      >
                        Set up
                      </Button>
                    ) : (
                      <>
                        {h.site && (
                          <Tooltip
                            label={isAdmin ? `Check whether https://${h.host} reaches this Aegis` : 'Read-only session: live site checks require admin role.'}
                            withArrow
                          >
                            <span>
                              <Button
                                size="compact-xs"
                                variant="subtle"
                                loading={checkingHost === h.host}
                                disabled={!isAdmin || checkingHost !== null}
                                leftSection={<IconWorldCheck size={12} />}
                                onClick={() => void handleCheckHost(h.host)}
                              >
                                Check
                              </Button>
                            </span>
                          </Tooltip>
                        )}
                        {h.site && (
                          <Tooltip label={`View events for site ${h.site}`} withArrow>
                            <Button
                              size="compact-xs"
                              variant="subtle"
                              color="gray"
                              leftSection={<IconActivity size={12} />}
                              onClick={() => onOpenSiteEvents(h.site!)}
                            >
                              Events
                            </Button>
                          </Tooltip>
                        )}
                      </>
                    )}
                  </Group>
                </Table.Td>
              </Table.Tr>
            );
          })}
        </Table.Tbody>
      </Table>
    </Table.ScrollContainer>
  );

  return (
    <Stack gap="md">
      <PageHeader
        title="Domains"
        description="A site is a website Aegis protects. It can answer to several domains."
        rightSection={
          <Group gap="xs">
            <SegmentedControl
              size="xs"
              value={windowKey}
              onChange={(v) => setWindowKey(v as WindowKey)}
              data={[
                { value: '24h', label: '24h' },
                { value: '7d', label: '7d' },
                { value: '30d', label: '30d' },
              ]}
            />
            <Button
              size="xs"
              variant="light"
              loading={loading}
              leftSection={<IconRefresh size={14} />}
              onClick={() => void loadDomains(windowKey)}
            >
              Refresh
            </Button>
          </Group>
        }
      />

      <SimpleGrid cols={{ base: 2, md: 4 }} spacing="md">
        <Card
          withBorder
          padding="md"
          style={{ cursor: 'pointer', borderColor: statusFilter === 'attention' ? 'var(--mantine-primary-color-filled)' : undefined }}
          onClick={() => setStatusFilter((cur) => (cur === 'attention' ? 'all' : 'attention'))}
        >
          <Text size="xs" tt="uppercase" fw={700} c="dimmed">
            Needs attention
          </Text>
          <Group justify="space-between" mt="xs">
            <Text size="xl" fw={700} c={summary.attention > 0 ? 'orange' : 'teal'}>
              {summary.attention}
            </Text>
            <Badge size="xs" variant="light" color={summary.attention > 0 ? 'orange' : 'teal'}>
              {summary.attention > 0 ? 'Review' : 'All set'}
            </Badge>
          </Group>
          <Text size="xs" c="dimmed" mt={4}>
            Unmatched, catch-all, or not set up
          </Text>
        </Card>

        <Card
          withBorder
          padding="md"
          style={{ cursor: 'pointer', borderColor: statusFilter === 'protected' ? 'var(--mantine-primary-color-filled)' : undefined }}
          onClick={() => setStatusFilter((cur) => (cur === 'protected' ? 'all' : 'protected'))}
        >
          <Text size="xs" tt="uppercase" fw={700} c="dimmed">
            Protected
          </Text>
          <Group justify="space-between" mt="xs">
            <Text size="xl" fw={700}>
              {summary.protectedCount}
            </Text>
            <Badge size="xs" variant="light" color="teal">
              Enforce
            </Badge>
          </Group>
          <Text size="xs" c="dimmed" mt={4}>
            Active traffic on enforcing sites
          </Text>
        </Card>

        <Card
          withBorder
          padding="md"
          style={{ cursor: 'pointer', borderColor: statusFilter === 'watch_only' ? 'var(--mantine-primary-color-filled)' : undefined }}
          onClick={() => setStatusFilter((cur) => (cur === 'watch_only' ? 'all' : 'watch_only'))}
        >
          <Text size="xs" tt="uppercase" fw={700} c="dimmed">
            Watch-only
          </Text>
          <Group justify="space-between" mt="xs">
            <Text size="xl" fw={700}>
              {summary.watchOnly}
            </Text>
            <Badge size="xs" variant="light" color="yellow">
              Shadow
            </Badge>
          </Group>
          <Text size="xs" c="dimmed" mt={4}>
            Logging decisions without blocking
          </Text>
        </Card>

        <Card
          withBorder
          padding="md"
          style={{ cursor: 'pointer', borderColor: statusFilter === 'no_traffic' ? 'var(--mantine-primary-color-filled)' : undefined }}
          onClick={() => setStatusFilter((cur) => (cur === 'no_traffic' ? 'all' : 'no_traffic'))}
        >
          <Text size="xs" tt="uppercase" fw={700} c="dimmed">
            No visits yet
          </Text>
          <Group justify="space-between" mt="xs">
            <Text size="xl" fw={700}>
              {summary.noTraffic}
            </Text>
            <Badge size="xs" variant="light" color="gray">
              Quiet
            </Badge>
          </Group>
          <Text size="xs" c="dimmed" mt={4}>
            Configured on a site, 0 hits in {windowKey}
          </Text>
        </Card>
      </SimpleGrid>

      {report && report.truncated > 0 && (
        <Alert color="yellow" variant="light" icon={<IconAlertTriangle size={16} />}>
          <Text size="xs">
            {report.truncated.toLocaleString()} extra unlisted hostname(s) (mostly scanners) were omitted past the 500-hostname cap.
          </Text>
        </Alert>
      )}

      {checkResult && (
        <Alert
          color={checkResult.behind_aegis && checkResult.problems.length === 0 ? 'teal' : 'orange'}
          variant="light"
          withCloseButton
          onClose={() => setCheckResult(null)}
          title={
            checkResult.behind_aegis
              ? `${checkResult.host} is reaching this Aegis (site "${checkResult.route}")`
              : `${checkResult.host} check found issues`
          }
        >
          <Stack gap={4}>
            {checkResult.problems.length === 0 ? (
              <Text size="xs">
                Answered with HTTP {checkResult.http_status} in {checkResult.mode === 'shadow' ? 'watch-only' : checkResult.mode} mode.
              </Text>
            ) : (
              checkResult.problems.map((p, i) => (
                <Text key={i} size="xs">
                  • {p}
                </Text>
              ))
            )}
          </Stack>
        </Alert>
      )}

      <Card withBorder padding="sm">
        <Group gap="sm" wrap="wrap">
          <TextInput
            style={{ flex: 1, minWidth: 220 }}
            placeholder="Filter by domain, hostname, or site..."
            leftSection={<IconSearch size={16} />}
            value={query}
            onChange={(e) => setQuery(e.currentTarget.value)}
          />
          <Select
            data={STATUS_FILTER_OPTIONS}
            value={statusFilter}
            allowDeselect={false}
            onChange={(v) => setStatusFilter(v ?? 'all')}
            w={240}
          />
        </Group>
      </Card>

      {error && (
        <Alert color="red" variant="light" title="Could not load domains">
          {error}
        </Alert>
      )}

      {loading && !report ? (
        <Group gap="xs" py="md" justify="center">
          <Loader size="sm" />
          <Text size="sm" c="dimmed">
            Loading domains report...
          </Text>
        </Group>
      ) : realDomains.length === 0 && !oddGroup ? (
        <Card withBorder padding="md">
          <Text size="sm" c="dimmed">
            No domains match your current filters.
          </Text>
        </Card>
      ) : (
        <Stack gap="md">
          {realDomains.map((d) => {
            const meta = STATUS_META[d.status];
            const totalReq = d.hostnames.reduce((sum, h) => sum + h.requests, 0);
            const totalBlocked = d.hostnames.reduce((sum, h) => sum + h.blocked, 0);
            return (
              <Card key={d.domain} withBorder padding="md">
                <Stack gap="sm">
                  <Group justify="space-between" align="center" wrap="wrap" gap="xs">
                    <Group gap="xs" wrap="wrap">
                      <Text fw={700} size="md">
                        {d.domain}
                      </Text>
                      <Badge size="xs" variant="light" color={meta.color}>
                        {meta.label}
                      </Badge>
                      {d.cloudflare && (
                        <Badge size="xs" variant="outline" color="blue" leftSection={<IconCloud size={11} />}>
                          Cloudflare
                        </Badge>
                      )}
                    </Group>
                    <Group gap="sm">
                      <Text size="xs" c="dimmed">
                        {totalReq.toLocaleString()} req · {totalBlocked.toLocaleString()} blocked ({windowKey})
                      </Text>
                      {d.hostnames.length === 0 && plainHostname(d.domain) !== '' && (
                        <Button
                          size="compact-xs"
                          variant="light"
                          color="orange"
                          leftSection={<IconPlus size={12} />}
                          onClick={() =>
                            setSetupTarget({
                              host: d.domain,
                              domain: d.domain,
                              status: d.status,
                              cloudflare: d.cloudflare,
                              catchAll: report?.catch_all,
                            })
                          }
                        >
                          Set up
                        </Button>
                      )}
                    </Group>
                  </Group>

                  {d.hostnames.length > 0 ? (
                    renderHostTable(d)
                  ) : (
                    <Text size="xs" c="dimmed">
                      Listed as a Cloudflare zone with no Aegis site or traffic yet. Click Set up to add a site for {d.domain}.
                    </Text>
                  )}
                </Stack>
              </Card>
            );
          })}

          {oddGroup && (
            <Card withBorder padding="md">
              <Stack gap="sm">
                <Group
                  justify="space-between"
                  align="center"
                  style={{ cursor: 'pointer' }}
                  onClick={() => setShowOddHosts((v) => !v)}
                >
                  <Group gap="xs">
                    {showOddHosts ? <IconChevronDown size={16} /> : <IconChevronRight size={16} />}
                    <div>
                      <Text fw={600} size="sm">
                        Direct IP addresses &amp; unrecognized hosts ({oddGroup.hostnames.length})
                      </Text>
                      <Text size="xs" c="dimmed">
                        Usually scanners probing your server IP directly or sending odd Host headers.
                      </Text>
                    </div>
                  </Group>
                  <Badge size="xs" variant="light" color={STATUS_META[oddGroup.status].color}>
                    {STATUS_META[oddGroup.status].label}
                  </Badge>
                </Group>
                <Collapse in={showOddHosts}>{renderHostTable(oddGroup)}</Collapse>
              </Stack>
            </Card>
          )}
        </Stack>
      )}

      <Drawer
        opened={Boolean(setupTarget)}
        onClose={() => setSetupTarget(null)}
        position="right"
        size="md"
        title={setupTarget ? `Set up ${setupTarget.host}` : 'Set up a domain'}
      >
        {setupTarget && (
          <Stack gap="md">
            <Text size="xs" c="dimmed">
              A site is the website Aegis protects; it can answer to several domains. Aegis never changes your Cloudflare DNS or tunnel settings, so
              you control every step.
            </Text>

            <Paper withBorder p="sm" radius="md">
              <Stack gap="xs">
                <Group justify="space-between">
                  <Text size="sm" fw={600}>
                    1. Add a site in Aegis
                  </Text>
                  <Badge size="xs" variant="light" color="indigo">
                    Start in watch-only
                  </Badge>
                </Group>
                <Text size="xs" c="dimmed">
                  We will prefill the new site form with{' '}
                  <Code>{suggestedHostsLabel(setupTarget.host, setupTarget.domain)}</Code> in watch-only mode above{' '}
                  {setupTarget.catchAll ? (
                    <>
                      catch-all <Code>{setupTarget.catchAll}</Code>
                    </>
                  ) : (
                    'any catch-all'
                  )}
                  , so visitors are never blocked while you verify routing.
                </Text>
                <Button
                  size="xs"
                  leftSection={<IconPlus size={14} />}
                  onClick={() => {
                    const target = setupTarget;
                    setSetupTarget(null);
                    onAddSiteForHost(target.host, target.domain || undefined);
                  }}
                >
                  Open Add site form
                </Button>
              </Stack>
            </Paper>

            <Paper withBorder p="sm" radius="md">
              <Stack gap="xs">
                <Group justify="space-between">
                  <Text size="sm" fw={600}>
                    2. Point traffic to Aegis
                  </Text>
                  {setupTarget.status === 'catch_all' || setupTarget.status === 'unmatched' ? (
                    <Badge size="xs" variant="light" color="teal" leftSection={<IconCheck size={11} />}>
                      Already reaching Aegis
                    </Badge>
                  ) : (
                    <Badge size="xs" variant="light" color="orange">
                      Operator action
                    </Badge>
                  )}
                </Group>
                {setupTarget.status === 'catch_all' || setupTarget.status === 'unmatched' ? (
                  <Text size="xs" c="dimmed">
                    Visits for <Code>{setupTarget.host}</Code> are already arriving at Aegis. No DNS or Cloudflare Tunnel change is needed unless
                    you also want the <Code>www.</Code> hostname routed here.
                  </Text>
                ) : (
                  <Stack gap={6}>
                    <Text size="xs" c="dimmed">
                      In Cloudflare (or your DNS/proxy provider), route <Code>{suggestedHostsLabel(setupTarget.host, setupTarget.domain)}</Code> to
                      this Aegis node:
                    </Text>
                    <Text size="xs">
                      • <strong>Cloudflare Tunnel:</strong> Zero Trust &gt; Networks &gt; Tunnels &gt; Public Hostname &gt; Service: the address
                      of Aegis inside your tunnel network (<Code>http://aegis:8080</Code> in the example compose)
                    </Text>
                    <Text size="xs">
                      • <strong>Direct proxied DNS:</strong> Point A/AAAA/CNAME to your Aegis server and ensure <Code>cloudflare</Code> (or your
                      proxy CIDR) is in <Code>identity.trusted_proxies</Code>.
                    </Text>
                  </Stack>
                )}
              </Stack>
            </Paper>

            <Paper withBorder p="sm" radius="md">
              <Stack gap="xs">
                <Text size="sm" fw={600}>
                  3. Verify &amp; switch to Enforce
                </Text>
                <Text size="xs" c="dimmed">
                  After saving the site, click <strong>Check</strong> on the Sites or Domains page (or run{' '}
                  <Code>aegisctl check {setupTarget.host}</Code>). Once it confirms traffic reaches this Aegis cleanly, switch the site from{' '}
                  <strong>Watch-only</strong> to <strong>Enforce</strong>.
                </Text>
              </Stack>
            </Paper>

            <Divider />
            <Group justify="flex-end">
              <Button variant="default" size="xs" onClick={() => setSetupTarget(null)}>
                Close
              </Button>
            </Group>
          </Stack>
        )}
      </Drawer>
    </Stack>
  );
}
