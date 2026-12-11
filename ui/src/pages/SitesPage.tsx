import { useEffect, useMemo, useState } from 'react';
import {
  ActionIcon,
  Alert,
  Anchor,
  Badge,
  Button,
  Card,
  Code,
  Divider,
  Drawer,
  Group,
  List,
  Paper,
  SegmentedControl,
  Select,
  SimpleGrid,
  Stack,
  Switch,
  Table,
  Tabs,
  Text,
  TextInput,
  Tooltip,
} from '@mantine/core';
import { useDisclosure } from '@mantine/hooks';
import {
  IconActivity,
  IconAdjustmentsHorizontal,
  IconArrowDown,
  IconArrowRight,
  IconArrowUp,
  IconEdit,
  IconPlus,
  IconRoute,
  IconSearch,
  IconShieldCheck,
  IconTrash,
  IconWorldCheck,
} from '@tabler/icons-react';
import { AegisConfig, RouteConfig } from '../api/configTypes';
import { AegisEvent, NodeStatus, SiteCheck, api, formatAge } from '../api/client';
import { CatchAllNotice } from '../components/CatchAllNotice';
import { FieldLabel } from '../components/FieldLabel';
import { ConfigPageHeader } from '../components/PageHeader';
import { catchAllTrafficHits, isCatchAllHosts } from '../utils/catchAll';
import { plainHostname, pointsAtItself, websiteAddressProblem } from '../utils/input';

const DAY_MS = 24 * 60 * 60 * 1000;
const SETUP_GUIDE_URL = 'https://github.com/doppelops/aegis/blob/main/docs/ADDING_A_SITE.md';


export type SiteIntent =
  | { action: 'open'; name: string }
  | { action: 'add'; host?: string; domain?: string }
  | null;

interface Props {
  draft: AegisConfig | null;
  status: NodeStatus | null;
  events: AegisEvent[];
  dirty: boolean;
  canApply: boolean;
  isAdmin?: boolean;
  saving: boolean;
  intent: SiteIntent;
  onConsumeIntent: () => void;
  onChange: (updater: (c: AegisConfig) => void) => void;
  onSave: () => void;
  onValidate: () => void;
  onDiscard: () => void;
  onOpenEvents: (routeName: string) => void;
  onOpenProfile: (profileName: string) => void;
}

const PROTOCOL_LABELS = { mcp: 'MCP server', a2a: 'A2A agent', agent: 'Generic agent / API' } as const;

const isAgentProtocol = (p: string | undefined): p is keyof typeof PROTOCOL_LABELS => p === 'mcp' || p === 'a2a' || p === 'agent';

const splitLinesOrCommas = (s: string) =>
  s
    .split(/[\r\n,]+/)
    .map((x) => x.trim())
    .filter(Boolean);

export function SitesPage({
  draft,
  status,
  events,
  dirty,
  canApply,
  isAdmin = true,
  saving,
  intent,
  onConsumeIntent,
  onChange,
  onSave,
  onValidate,
  onDiscard,
  onOpenEvents,
  onOpenProfile,
}: Props) {
  const [query, setQuery] = useState('');
  const [checking, setChecking] = useState<string | null>(null);
  const [checkResults, setCheckResults] = useState<SiteCheck[]>([]);
  const [drawerOpen, { open, close }] = useDisclosure(false);
  const [drawerTab, setDrawerTab] = useState<string>('routing');
  const [editIdx, setEditIdx] = useState<number | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);

  const [rName, setRName] = useState('');
  const [rUpstream, setRUpstream] = useState('');
  const [rHosts, setRHosts] = useState('');
  const [rPaths, setRPaths] = useState('');
  const [rProfile, setRProfile] = useState('default');
  const [rRewriteHost, setRRewriteHost] = useState(false);
  const [rStrip, setRStrip] = useState('');
  const [rMode, setRMode] = useState<'' | 'enforce' | 'shadow'>('');
  const [rWaf, setRWaf] = useState<'' | 'off' | 'observe' | 'enforce'>('');
  const [rDisplay, setRDisplay] = useState('');
  const [rProtocol, setRProtocol] = useState<NonNullable<RouteConfig['protocol']>>('');
  const [formErr, setFormErr] = useState<string | null>(null);

  const routes = draft?.server?.proxy?.routes ?? [];

  const profileNames = useMemo(
    () =>
      Array.from(
        new Set([
          'default',
          ...Object.keys(draft?.policies?.profiles ?? {}),
          ...(rProfile ? [rProfile] : []),
        ]),
      ),
    [draft, rProfile],
  );

  const knownUpstreams = useMemo(() => {
    const byUpstream = new Map<string, string[]>();
    for (const route of routes) {
      const u = route.upstream?.trim();
      if (!u) continue;
      const list = byUpstream.get(u) ?? [];
      if (route.name && !list.includes(route.name)) list.push(route.name);
      byUpstream.set(u, list);
    }
    return Array.from(byUpstream.entries()).map(([upstream, sites]) => ({ upstream, sites }));
  }, [routes]);

  const activityFor = (name: string) => status?.route_activity?.find((a) => a.name === name);
  const upLongEnough = (status?.uptime_seconds ?? 0) * 1000 >= DAY_MS;
  const isQuiet = (name: string) => {
    const a = activityFor(name);
    if (!a) return false;
    if (!a.last_request_at) return upLongEnough;
    return Date.now() - new Date(a.last_request_at).getTime() > DAY_MS;
  };
  const checkableHosts = (r: RouteConfig) => (r.hosts ?? []).filter((h) => h && h !== '*');

  const runCheck = async (r: RouteConfig) => {
    setChecking(r.name);
    const out: SiteCheck[] = [];
    for (const host of checkableHosts(r)) {
      try {
        out.push(await api.checkSite(host));
      } catch (err) {
        out.push({
          host,
          route: r.name,
          url: '',
          behind_aegis: false,
          answered_by_aegis: false,
          this_instance: false,
          problems: [err instanceof Error ? err.message : 'check failed'],
        });
      }
    }
    setCheckResults(out);
    setChecking(null);
  };

  const openAdd = (prefillHost?: string, registeredDomain?: string) => {
    const cleanHost = plainHostname(prefillHost ?? '');
    const suggestedName = cleanHost
      ? cleanHost.replace(/^www\./, '').split('.')[0].replace(/[^a-zA-Z0-9_-]/g, '') || `site-${routes.length + 1}`
      : `site-${routes.length + 1}`;
    let prefillHosts = cleanHost;
    if (cleanHost) {
      if (cleanHost.startsWith('www.')) {
        const bare = cleanHost.slice(4);
        if (bare) prefillHosts = `${bare}, ${cleanHost}`;
      } else if ((registeredDomain && cleanHost === registeredDomain) || (!registeredDomain && cleanHost.split('.').length === 2)) {
        prefillHosts = `${cleanHost}, www.${cleanHost}`;
      }
    }
    setEditIdx(null);
    setRName(suggestedName);
    setRUpstream('');
    setRHosts(prefillHosts);
    setRPaths('');
    setRProfile(profileNames[0] ?? 'default');
    setRRewriteHost(false);
    setRStrip('');
    setRMode('shadow');
    setRWaf('');
    setRDisplay('');
    setRProtocol('');
    setFormErr(null);
    setConfirmDelete(false);
    setDrawerTab('routing');
    open();
  };

  const openEdit = (idx: number) => {
    const r = routes[idx];
    if (!r) return;
    setEditIdx(idx);
    setRName(r.name);
    setRUpstream(r.upstream);
    setRHosts((r.hosts ?? []).join(', '));
    setRPaths((r.paths ?? []).join(', '));
    setRProfile(r.profile || 'default');
    setRRewriteHost(Boolean(r.rewrite_host));
    setRStrip((r.strip_request_headers ?? []).join(', '));
    setRMode(r.enforcement ?? '');
    setRWaf(r.waf ?? '');
    setRDisplay(r.display_name ?? '');
    setRProtocol(r.protocol ?? '');
    setFormErr(null);
    setConfirmDelete(false);
    setDrawerTab('routing');
    open();
  };

  useEffect(() => {
    if (!intent || !draft) return;
    if (intent.action === 'add') {
      openAdd(intent.host, intent.domain);
    } else if (intent.action === 'open') {
      const idx = routes.findIndex((r) => r.name === intent.name);
      if (idx >= 0) openEdit(idx);
    }
    onConsumeIntent();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [intent, draft]);

  if (!draft) return <Text c="dimmed">Loading sites...</Text>;

  const filteredRoutes = routes
    .map((r, idx) => ({ r, idx }))
    .filter(({ r }) => {
      const q = query.trim().toLowerCase();
      if (!q) return true;
      return (
        r.name.toLowerCase().includes(q) ||
        r.upstream.toLowerCase().includes(q) ||
        (r.hosts ?? []).some((h) => h.toLowerCase().includes(q)) ||
        (r.profile || 'default').toLowerCase().includes(q)
      );
    });

  const saveRoute = (e: React.FormEvent) => {
    e.preventDefault();
    const name = rName.trim();
    const upstream = rUpstream.trim();
    if (!name || !upstream) {
      setFormErr('Name and website address are required.');
      setDrawerTab('routing');
      return;
    }
    const problem = websiteAddressProblem(upstream, rHosts);
    if (problem) {
      setFormErr(problem);
      setDrawerTab('routing');
      return;
    }
    const r: RouteConfig = {
      ...(editIdx === null ? {} : routes[editIdx]),
      name,
      upstream,
      profile: rProfile.trim() || 'default',
    };
    delete r.rewrite_host;
    delete r.enforcement;
    delete r.waf;
    delete r.display_name;
    delete r.protocol;
    delete r.strip_request_headers;
    delete r.hosts;
    delete r.paths;
    if (rRewriteHost) r.rewrite_host = true;
    if (rMode) r.enforcement = rMode;
    if (rWaf) r.waf = rWaf;
    if (rDisplay.trim()) r.display_name = rDisplay.trim();
    if (rProtocol && rProtocol !== 'web') r.protocol = rProtocol;
    const strip = splitLinesOrCommas(rStrip);
    if (strip.length) r.strip_request_headers = strip;
    const hosts = splitLinesOrCommas(rHosts);
    const paths = splitLinesOrCommas(rPaths);
    if (hosts.length) r.hosts = hosts;
    if (paths.length) r.paths = paths;
    onChange((c) => {
      if (!c.server.proxy) c.server.proxy = { routes: [] };
      if (!c.server.proxy.routes) c.server.proxy.routes = [];
      if (editIdx === null) {
        const list = c.server.proxy.routes;
        // Insert specific sites above any catch-all route so they stay reachable.
        const catchAllIdx = isCatchAllHosts(r.hosts)
          ? -1
          : list.findIndex((item) => isCatchAllHosts(item.hosts));
        if (catchAllIdx >= 0) list.splice(catchAllIdx, 0, r);
        else list.push(r);
      } else {
        c.server.proxy.routes[editIdx] = r;
      }
    });
    close();
  };

  const moveRoute = (idx: number, delta: number) => {
    const target = idx + delta;
    if (target < 0 || target >= routes.length) return;
    onChange((c) => {
      const list = c.server.proxy.routes;
      const tmp = list[idx];
      list[idx] = list[target];
      list[target] = tmp;
    });
  };

  const deleteRoute = (idx: number) => {
    onChange((c) => {
      c.server.proxy.routes.splice(idx, 1);
    });
    if (editIdx === idx) close();
  };

  const selectedRoute = editIdx !== null ? routes[editIdx] : null;
  const selectedAct = selectedRoute ? activityFor(selectedRoute.name) : undefined;
  const selectedProfile = draft.policies?.profiles?.[rProfile] ?? { presets: [], rules: [] };
  const selectedCheckResults = selectedRoute
    ? checkResults.filter((c) => c.route === selectedRoute.name)
    : [];
  const catchAllHits = catchAllTrafficHits(status, events, routes);

  return (
    <Stack gap="md">
      <ConfigPageHeader
        title="Sites"
        description="A site is a website Aegis protects. It can answer to several domains. Click any site to configure routing, protection, and headers."
        dirty={dirty}
        canApply={canApply}
        canValidate={isAdmin}
        saving={saving}
        onValidate={onValidate}
        onSave={onSave}
        onDiscard={onDiscard}
      />

      <CatchAllNotice hits={catchAllHits} onAddHost={(host) => openAdd(host)} />

      <Card withBorder padding="md">
        <Group justify="space-between" align="center" mb="sm" wrap="wrap" gap="sm">
          <div>
            <Text fw={600}>Configured sites</Text>
            <Text size="xs" c="dimmed">
              First match wins. Put specific domains above any catch-all (<Code>*</Code>).
            </Text>
          </div>
          <Group gap="xs">
            {routes.length > 4 && (
              <TextInput
                size="xs"
                w={220}
                placeholder="Filter sites..."
                leftSection={<IconSearch size={14} />}
                value={query}
                onChange={(e) => setQuery(e.currentTarget.value)}
              />
            )}
            <Button size="xs" leftSection={<IconPlus size={14} />} onClick={() => openAdd()}>
              Add site
            </Button>
          </Group>
        </Group>

        {routes.length === 0 ? (
          draft.server.mode !== 'forward-auth' ? (
            <Alert color="yellow" variant="light">
              No sites configured. Add at least one site for <Code>{draft.server.mode}</Code> mode.
            </Alert>
          ) : (
            <Text size="sm" c="dimmed">
              No sites configured. Routes are optional in forward-auth mode.
            </Text>
          )
        ) : filteredRoutes.length === 0 ? (
          <Text size="sm" c="dimmed">
            No sites match &quot;{query}&quot;.
          </Text>
        ) : (
          <Table.ScrollContainer minWidth={780}>
            <Table striped highlightOnHover verticalSpacing="xs" horizontalSpacing="xs">
              <Table.Thead>
                <Table.Tr>
                  <Table.Th w={36}>#</Table.Th>
                  <Table.Th>Site</Table.Th>
                  <Table.Th>Hosts</Table.Th>
                  <Table.Th>Paths</Table.Th>
                  <Table.Th>
                    <FieldLabel label="Upstream" tip="Origin server URL that receives matched requests." />
                  </Table.Th>
                  <Table.Th>
                    <FieldLabel label="Profile" tip="Policy profile used to score and filter requests on this site." />
                  </Table.Th>
                  <Table.Th>
                    <FieldLabel label="Mode" tip="Enforce challenges and blocks traffic. Watch only logs decisions without blocking." />
                  </Table.Th>
                  <Table.Th>Last request</Table.Th>
                  <Table.Th>Actions</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {filteredRoutes.map(({ r, idx }) => {
                  const act = activityFor(r.name);
                  const canCheck = isAdmin && checkableHosts(r).length > 0 && Boolean(act);
                  const checkTip = !isAdmin
                    ? 'Read-only session: live site checks require admin role.'
                    : !act
                      ? 'Save and apply this site before checking.'
                      : checkableHosts(r).length === 0
                        ? 'Add a specific hostname to run a live check.'
                        : 'Check that this site reaches Aegis.';
                  return (
                    <Table.Tr
                      key={`${r.name}-${idx}`}
                      onClick={() => openEdit(idx)}
                      style={{ cursor: 'pointer' }}
                    >
                      <Table.Td>
                        <Text size="xs" c="dimmed" ff="monospace">
                          {idx + 1}
                        </Text>
                      </Table.Td>
                      <Table.Td>
                        <Stack gap={2}>
                          <Group gap={6} wrap="nowrap">
                            <Text size="sm" fw={600}>
                              {r.name}
                            </Text>
                            {isAgentProtocol(r.protocol) && (
                              <Tooltip label={PROTOCOL_LABELS[r.protocol]} withArrow>
                                <Badge size="xs" variant="light" color="grape">
                                  {r.protocol.toUpperCase()}
                                </Badge>
                              </Tooltip>
                            )}
                          </Group>
                          {r.display_name && (
                            <Text size="xs" c="dimmed">
                              {r.display_name}
                            </Text>
                          )}
                        </Stack>
                      </Table.Td>
                      <Table.Td>
                        <Stack gap={2} align="flex-start">
                          {(r.hosts?.length ? r.hosts : ['*']).map((h) => (
                            <Code key={h}>{h}</Code>
                          ))}
                          {isCatchAllHosts(r.hosts) && (act?.requests ?? 0) > 0 && (
                            <Badge size="xs" variant="light" color="gray">
                              catch-all traffic
                            </Badge>
                          )}
                        </Stack>
                      </Table.Td>
                      <Table.Td>
                        <Code>{r.paths?.length ? r.paths.join(', ') : '/*'}</Code>
                      </Table.Td>
                      <Table.Td>
                        <Stack gap={2} align="flex-start">
                          <Tooltip label={r.upstream} withArrow openDelay={300}>
                            <Code
                              style={{
                                display: 'inline-block',
                                maxWidth: 240,
                                overflow: 'hidden',
                                textOverflow: 'ellipsis',
                                whiteSpace: 'nowrap',
                              }}
                            >
                              {r.upstream}
                            </Code>
                          </Tooltip>
                          {r.rewrite_host && (
                            <Badge size="xs" variant="dot" color="gray">
                              host rewrite
                            </Badge>
                          )}
                        </Stack>
                      </Table.Td>
                      <Table.Td>
                        <Badge size="xs" variant="light" color="indigo" style={{ minWidth: 'max-content' }}>
                          {r.profile || 'default'}
                        </Badge>
                      </Table.Td>
                      <Table.Td>
                        {act ? (
                          <Badge size="xs" variant="light" color={act.mode === 'shadow' ? 'gray' : 'teal'} style={{ minWidth: 'max-content' }}>
                            {act.mode === 'shadow' ? 'watch only' : 'enforce'}
                          </Badge>
                        ) : (
                          <Badge size="xs" variant="outline" color="yellow" style={{ minWidth: 'max-content' }}>
                            pending
                          </Badge>
                        )}
                      </Table.Td>
                      <Table.Td style={{ whiteSpace: 'nowrap' }}>
                        {act ? (
                          <Tooltip label={`${act.requests ?? 0} requests since start`} withArrow>
                            <Stack gap={0}>
                              <Text size="xs" c={isQuiet(r.name) ? 'orange' : undefined}>
                                {act.last_request_at ? formatAge(act.last_request_at) : 'none since start'}
                              </Text>
                              {isQuiet(r.name) && (
                                <Text size="xs" c="orange">
                                  quiet 24h
                                </Text>
                              )}
                            </Stack>
                          </Tooltip>
                        ) : (
                          <Text size="xs" c="dimmed">
                            not live yet
                          </Text>
                        )}
                      </Table.Td>
                      <Table.Td onClick={(e) => e.stopPropagation()}>
                        <Group gap={2} wrap="nowrap">
                          <Tooltip label={checkTip} withArrow>
                            <span>
                              <ActionIcon
                                aria-label="Check site"
                                size="sm"
                                variant="subtle"
                                color="teal"
                                disabled={!canCheck}
                                loading={checking === r.name}
                                onClick={() => void runCheck(r)}
                              >
                                <IconWorldCheck size={14} />
                              </ActionIcon>
                            </span>
                          </Tooltip>
                          <Tooltip label="Move up" withArrow>
                            <span>
                              <ActionIcon
                                aria-label="Move up"
                                size="sm"
                                variant="subtle"
                                disabled={idx === 0 || Boolean(query.trim())}
                                onClick={() => moveRoute(idx, -1)}
                              >
                                <IconArrowUp size={14} />
                              </ActionIcon>
                            </span>
                          </Tooltip>
                          <Tooltip label="Move down" withArrow>
                            <span>
                              <ActionIcon
                                aria-label="Move down"
                                size="sm"
                                variant="subtle"
                                disabled={idx === routes.length - 1 || Boolean(query.trim())}
                                onClick={() => moveRoute(idx, 1)}
                              >
                                <IconArrowDown size={14} />
                              </ActionIcon>
                            </span>
                          </Tooltip>
                          <Tooltip label="Edit site" withArrow>
                            <ActionIcon aria-label="Edit site" size="sm" variant="subtle" onClick={() => openEdit(idx)}>
                              <IconEdit size={14} />
                            </ActionIcon>
                          </Tooltip>
                          <Tooltip label="Delete site" withArrow>
                            <ActionIcon
                              aria-label="Delete site"
                              size="sm"
                              variant="subtle"
                              color="red"
                              onClick={() => deleteRoute(idx)}
                            >
                              <IconTrash size={14} />
                            </ActionIcon>
                          </Tooltip>
                        </Group>
                      </Table.Td>
                    </Table.Tr>
                  );
                })}
              </Table.Tbody>
            </Table>
          </Table.ScrollContainer>
        )}

        {checkResults.length > 0 && (
          <Stack gap="xs" mt="sm">
            {checkResults.map((res) => (
              <Alert
                key={`${res.route}-${res.host}`}
                color={res.behind_aegis && res.problems.length === 0 ? 'teal' : 'red'}
                variant="light"
                withCloseButton
                onClose={() => setCheckResults((prev) => prev.filter((item) => item.host !== res.host))}
                title={`${res.host}: ${res.behind_aegis ? 'behind Aegis' : 'not behind Aegis'}`}
              >
                <Stack gap={2}>
                  {res.seen && (
                    <Text size="xs">
                      Site <Code>{res.seen.route || 'none'}</Code> · {res.mode === 'shadow' ? 'watch only' : 'enforce'} · sender{' '}
                      <Code>{res.seen.peer}</Code> ({res.seen.trusted_peer ? 'trusted' : 'not trusted'}) · visitor IP{' '}
                      <Code>{res.seen.client_ip}</Code>
                    </Text>
                  )}
                  {res.problems.map((p) => (
                    <Text key={p} size="xs">
                      {p}
                    </Text>
                  ))}
                </Stack>
              </Alert>
            ))}
          </Stack>
        )}
      </Card>

      <Drawer
        opened={drawerOpen}
        onClose={close}
        position="right"
        size="lg"
        title={
          <Group gap="xs">
            <Text fw={600} size="md">
              {editIdx === null ? 'Add site' : rName || 'Edit site'}
            </Text>
            {selectedAct && (
              <Badge size="xs" variant="light" color={selectedAct.mode === 'shadow' ? 'gray' : 'teal'}>
                {selectedAct.mode === 'shadow' ? 'watch only' : 'enforce'}
              </Badge>
            )}
            {editIdx !== null && !selectedAct && (
              <Badge size="xs" variant="outline" color="yellow">
                unsaved
              </Badge>
            )}
          </Group>
        }
      >
        <form onSubmit={saveRoute} style={{ display: 'flex', flexDirection: 'column', height: 'calc(100vh - 90px)' }}>
          <Stack gap="md" style={{ flex: 1, overflowY: 'auto' }} pr={4}>
            {selectedRoute && (
              <Paper withBorder p="xs" radius="md">
                <Group justify="space-between" align="center" wrap="wrap" gap="xs">
                  <Text size="xs" c="dimmed">
                    {selectedAct
                      ? `${selectedAct.requests} requests since start · last ${selectedAct.last_request_at ? formatAge(selectedAct.last_request_at) : 'never'}`
                      : 'Apply changes to activate live traffic stats and checks.'}
                  </Text>
                  <Group gap="xs">
                    {selectedAct && (
                      <Button
                        size="compact-xs"
                        variant="light"
                        leftSection={<IconActivity size={13} />}
                        onClick={() => {
                          close();
                          onOpenEvents(selectedRoute.name);
                        }}
                      >
                        View events
                      </Button>
                    )}
                    {selectedAct && checkableHosts(selectedRoute).length > 0 && (
                      <Button
                        size="compact-xs"
                        variant="light"
                        color="teal"
                        disabled={!isAdmin}
                        loading={checking === selectedRoute.name}
                        leftSection={<IconWorldCheck size={13} />}
                        onClick={() => void runCheck(selectedRoute)}
                      >
                        Check site
                      </Button>
                    )}
                  </Group>
                </Group>
              </Paper>
            )}

            {formErr && (
              <Alert color="red" variant="light">
                {formErr}
              </Alert>
            )}

            <Tabs value={drawerTab} onChange={(v) => v && setDrawerTab(v)}>
              <Tabs.List mb="md">
                <Tabs.Tab value="routing" leftSection={<IconRoute size={14} />}>
                  Routing
                </Tabs.Tab>
                <Tabs.Tab value="protection" leftSection={<IconShieldCheck size={14} />}>
                  Protection
                </Tabs.Tab>
                <Tabs.Tab value="headers" leftSection={<IconAdjustmentsHorizontal size={14} />}>
                  Headers
                </Tabs.Tab>
              </Tabs.List>

              <Tabs.Panel value="routing">
                <Stack gap="sm">
                  <Text size="sm" c="dimmed">
                    Aegis checks everyone who visits your domain, then sends the good ones on to your website.
                  </Text>
                  <TextInput
                    label={
                      <FieldLabel
                        label="Your domain"
                        tip="Exact hostnames separated by commas, or * for all hosts. Subdomain wildcards like *.example.com are not supported. Leave blank to match every host."
                      />
                    }
                    description="What visitors type. Separate several with commas."
                    placeholder="example.com, www.example.com"
                    value={rHosts}
                    onChange={(e) => setRHosts(e.currentTarget.value)}
                  />
                  <div>
                    <Text size="sm" fw={500} mb={4}>
                      Where is your website?
                    </Text>
                    <SegmentedControl
                      fullWidth
                      value={rRewriteHost ? 'hosted' : 'own'}
                      onChange={(v) => setRRewriteHost(v === 'hosted')}
                      data={[
                        { value: 'hosted', label: 'On a hosting service' },
                        { value: 'own', label: 'On my own server' },
                      ]}
                    />
                  </div>
                  <TextInput
                    label={
                      <FieldLabel
                        label="Website address"
                        tip="Where Aegis sends visitors who pass its checks. The config file calls this the upstream."
                      />
                    }
                    description={
                      rRewriteHost
                        ? 'The address your host gave you (Cloudflare Pages or Workers, Render, Fly), not your own domain.'
                        : "Your server's address and port, as Aegis reaches it on your network."
                    }
                    placeholder={rRewriteHost ? 'https://my-site.pages.dev' : 'http://192.168.1.50:8000'}
                    value={rUpstream}
                    onChange={(e) => setRUpstream(e.currentTarget.value)}
                    required
                  />
                  {knownUpstreams.length > 0 && (
                    <div>
                      <Text size="xs" c="dimmed" mb={4}>
                        Or use one you already have:
                      </Text>
                      <Group gap={6} wrap="wrap">
                        {knownUpstreams.map((u) => {
                          const selected = rUpstream.trim() === u.upstream;
                          return (
                            <Button
                              key={u.upstream}
                              size="compact-xs"
                              variant={selected ? 'filled' : 'light'}
                              color={selected ? undefined : 'gray'}
                              onClick={() => {
                                setRUpstream(u.upstream);
                                if (editIdx === null) setRRewriteHost(u.upstream.startsWith('https://'));
                              }}
                            >
                              {u.upstream} ({u.sites.join(', ')})
                            </Button>
                          );
                        })}
                      </Group>
                    </div>
                  )}
                  {pointsAtItself(rUpstream, rHosts) && (
                    <Alert color="orange" variant="light" py="xs">
                      <Text size="xs">
                        That is your own domain, so Aegis would send visitors back to itself. Use the address of the server or
                        hosting service behind it.
                      </Text>
                    </Alert>
                  )}
                  {rUpstream.trim().startsWith('https://') && !rRewriteHost && (
                    <Alert color="blue" variant="light" py="xs">
                      <Group justify="space-between" align="center" gap="xs" wrap="wrap">
                        <Text size="xs">
                          An <Code>https://</Code> address is usually a hosting service.
                        </Text>
                        <Button size="compact-xs" variant="light" onClick={() => setRRewriteHost(true)}>
                          It is a hosting service
                        </Button>
                      </Group>
                    </Alert>
                  )}
                  <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="sm">
                    <TextInput
                      label={<FieldLabel label="Name" tip="Unique label shown in logs, events, and status checks." />}
                      description="A short nickname for this site."
                      placeholder="my-site"
                      value={rName}
                      onChange={(e) => setRName(e.currentTarget.value)}
                      required
                    />
                    <TextInput
                      label={
                        <FieldLabel label="Paths" tip="Exact paths or /prefix/* separated by commas. Leave blank to match every path." />
                      }
                      description="Leave blank for the whole website."
                      placeholder="/shop/*"
                      value={rPaths}
                      onChange={(e) => setRPaths(e.currentTarget.value)}
                    />
                  </SimpleGrid>
                  <Select
                    label={
                      <FieldLabel
                        label="Endpoint type"
                        tip="Tells Aegis what is behind this site. The config file calls it protocol."
                      />
                    }
                    data={[
                      { value: 'web', label: 'Standard website' },
                      { value: 'mcp', label: 'MCP server' },
                      { value: 'a2a', label: 'A2A agent' },
                      { value: 'agent', label: 'Generic agent / API' },
                    ]}
                    value={rProtocol || 'web'}
                    allowDeselect={false}
                    onChange={(v) => setRProtocol(v === 'mcp' || v === 'a2a' || v === 'agent' ? v : '')}
                  />
                  {isAgentProtocol(rProtocol) && (
                    <Alert color="grape" variant="light" py="xs">
                      <Text size="xs">
                        Never shows browser puzzles (returns JSON 429/403 instead), skips web-form firewall rules by default, and tracks
                        methods and tools on the Traffic &amp; agents page.
                      </Text>
                    </Alert>
                  )}
                  {editIdx === null && (
                    <Paper withBorder p="sm" radius="md">
                      <Text size="sm" fw={600} mb={4}>
                        What happens next
                      </Text>
                      <List type="ordered" size="xs" spacing={4}>
                        <List.Item>
                          Click <strong>Add to draft</strong>, then <strong>Save &amp; Apply</strong> at the top right.
                        </List.Item>
                        <List.Item>
                          Send your domain to Aegis, if it does not come here yet: add it to your Cloudflare Tunnel, or point its DNS
                          at the proxy in front of Aegis.
                        </List.Item>
                        <List.Item>
                          Press <strong>Check site</strong> (the globe button next to it) to confirm visitors arrive.
                        </List.Item>
                        <List.Item>
                          It starts as watch-only, so nothing is blocked. When you are happy, switch to Enforce under Protection.
                        </List.Item>
                      </List>
                      <Anchor size="xs" href={SETUP_GUIDE_URL} target="_blank" rel="noreferrer" mt={6} display="inline-block">
                        Full setup guide
                      </Anchor>
                    </Paper>
                  )}
                  {selectedCheckResults.length > 0 && (
                    <Stack gap="xs" mt="xs">
                      {selectedCheckResults.map((res) => (
                        <Alert
                          key={res.host}
                          color={res.behind_aegis && res.problems.length === 0 ? 'teal' : 'red'}
                          variant="light"
                          title={`${res.host}: ${res.behind_aegis ? 'behind Aegis' : 'not behind Aegis'}`}
                        >
                          {res.seen && (
                            <Text size="xs">
                              Sender <Code>{res.seen.peer}</Code> ({res.seen.trusted_peer ? 'trusted' : 'not trusted'}) · visitor IP{' '}
                              <Code>{res.seen.client_ip}</Code>
                            </Text>
                          )}
                          {res.problems.map((p) => (
                            <Text key={p} size="xs">
                              {p}
                            </Text>
                          ))}
                        </Alert>
                      ))}
                    </Stack>
                  )}
                </Stack>
              </Tabs.Panel>

              <Tabs.Panel value="protection">
                <Stack gap="md">
                  <div>
                    <Text size="sm" fw={500} mb={6}>
                      <FieldLabel
                        label="Enforcement mode"
                        tip="Watch only logs what Aegis would challenge or block without affecting visitors. Inherit uses the profile or global mode."
                      />
                    </Text>
                    <SegmentedControl
                      fullWidth
                      value={rMode || 'inherit'}
                      onChange={(v) => setRMode(v === 'shadow' || v === 'enforce' ? v : '')}
                      data={[
                        { value: 'inherit', label: 'Inherit' },
                        { value: 'shadow', label: 'Watch only' },
                        { value: 'enforce', label: 'Enforce' },
                      ]}
                    />
                  </div>

                  <div>
                    <Text size="sm" fw={500} mb={6}>
                      <FieldLabel
                        label="Web firewall mode"
                        tip="Overrides global waf.mode for this site when the Coraza firewall is enabled. Inherit uses the global WAF mode."
                      />
                    </Text>
                    <SegmentedControl
                      fullWidth
                      value={rWaf || 'inherit'}
                      onChange={(v) => setRWaf(v === 'off' || v === 'observe' || v === 'enforce' ? v : '')}
                      data={[
                        { value: 'inherit', label: 'Inherit' },
                        { value: 'off', label: 'Off' },
                        { value: 'observe', label: 'Observe' },
                        { value: 'enforce', label: 'Enforce' },
                      ]}
                    />
                  </div>

                  <Select
                    label={<FieldLabel label="Policy profile" tip="Reusable preset and rule set applied to requests matching this site." />}
                    data={profileNames}
                    value={rProfile}
                    allowDeselect={false}
                    onChange={(v) => v && setRProfile(v)}
                  />

                  <Paper withBorder p="sm" radius="md">
                    <Group justify="space-between" align="center" wrap="wrap" gap="xs">
                      <div>
                        <Text size="xs" fw={600}>
                          Profile: <Code>{rProfile}</Code>
                        </Text>
                        <Text size="xs" c="dimmed">
                          {(selectedProfile.presets ?? []).length} starter preset(s) · {(selectedProfile.rules ?? []).length} custom rule(s)
                          {selectedProfile.enforcement ? ` · mode ${selectedProfile.enforcement}` : ''}
                        </Text>
                      </div>
                      <Button
                        size="compact-xs"
                        variant="light"
                        rightSection={<IconArrowRight size={13} />}
                        onClick={() => {
                          close();
                          onOpenProfile(rProfile);
                        }}
                      >
                        Edit profile
                      </Button>
                    </Group>
                  </Paper>

                  <TextInput
                    label={
                      <FieldLabel
                        label="Challenge page name"
                        tip="Optional site name shown on this site's challenge page instead of the hostname. Max 64 characters."
                      />
                    }
                    placeholder="Shop Example"
                    maxLength={64}
                    value={rDisplay}
                    onChange={(e) => setRDisplay(e.currentTarget.value)}
                  />
                </Stack>
              </Tabs.Panel>

              <Tabs.Panel value="headers">
                <Stack gap="md">
                  <Switch
                    label={
                      <FieldLabel
                        label="Rewrite Host header"
                        tip="Sends the upstream hostname instead of the visitor's Host header. Required for Render, Fly, Cloud Run, and Cloudflare Pages or Workers. Also strips Cloudflare IP headers that those hosts reject."
                      />
                    }
                    checked={rRewriteHost}
                    onChange={(e) => setRRewriteHost(e.currentTarget.checked)}
                  />
                  <TextInput
                    label={
                      <FieldLabel
                        label="Strip request headers"
                        tip="Header names removed before forwarding requests to the upstream, separated by commas."
                      />
                    }
                    placeholder="X-Internal-Token"
                    value={rStrip}
                    onChange={(e) => setRStrip(e.currentTarget.value)}
                  />
                </Stack>
              </Tabs.Panel>
            </Tabs>
          </Stack>

          <div>
            <Divider my="sm" />
            <Group justify="space-between" align="center">
              {editIdx !== null ? (
                confirmDelete ? (
                  <Group gap="xs">
                    <Button size="xs" color="red" onClick={() => deleteRoute(editIdx)}>
                      Confirm delete
                    </Button>
                    <Button size="xs" variant="subtle" color="gray" onClick={() => setConfirmDelete(false)}>
                      Keep
                    </Button>
                  </Group>
                ) : (
                  <Button
                    size="xs"
                    variant="subtle"
                    color="red"
                    leftSection={<IconTrash size={14} />}
                    onClick={() => setConfirmDelete(true)}
                  >
                    Delete site
                  </Button>
                )
              ) : (
                <div />
              )}
              <Group gap="xs">
                <Button variant="default" size="sm" onClick={close}>
                  Cancel
                </Button>
                <Button type="submit" size="sm">
                  {editIdx === null ? 'Add to draft' : 'Update draft'}
                </Button>
              </Group>
            </Group>
          </div>
        </form>
      </Drawer>
    </Stack>
  );
}
