import { useEffect, useState } from 'react';
import {
  ActionIcon,
  Alert,
  Badge,
  Button,
  Card,
  Code,
  Group,
  Modal,
  NumberInput,
  Select,
  SimpleGrid,
  Stack,
  Switch,
  Table,
  Text,
  Textarea,
  TextInput,
  Title,
} from '@mantine/core';
import { useDisclosure } from '@mantine/hooks';
import {
  IconArrowDown,
  IconArrowUp,
  IconCheck,
  IconDeviceFloppy,
  IconEdit,
  IconPlus,
  IconTrash,
} from '@tabler/icons-react';
import { AegisConfig, ForwardAuthConfig, IdentityConfig, RouteConfig } from '../api/configTypes';

interface Props {
  cfg: AegisConfig | null;
  canApply: boolean;
  saving: boolean;
  onSave: (next: AegisConfig) => Promise<void>;
  onValidate: (next: AegisConfig) => Promise<void>;
}

const splitLinesOrCommas = (s: string) =>
  s
    .split(/[\r\n,]+/)
    .map((x) => x.trim())
    .filter(Boolean);

const defaultIdentity = (): IdentityConfig => ({
  trusted_proxies: [],
  client_ip_headers: [],
  ipv4_prefix_bits: 24,
  ipv6_prefix_bits: 56,
});

const defaultForwardAuth = (): ForwardAuthConfig => ({
  auth_path: '/_aegis/auth',
  challenge_base_url: '',
  allowed_redirect_hosts: [],
});

export function RoutesPage({ cfg, canApply, saving, onSave, onValidate }: Props) {
  const [draft, setDraft] = useState<AegisConfig | null>(cfg);
  const [modalOpen, { open, close }] = useDisclosure(false);
  const [editIdx, setEditIdx] = useState<number | null>(null);

  const [trustedProxiesText, setTrustedProxiesText] = useState('');
  const [clientIPHeadersText, setClientIPHeadersText] = useState('');
  const [allowedRedirectHostsText, setAllowedRedirectHostsText] = useState('');

  const [rName, setRName] = useState('');
  const [rUpstream, setRUpstream] = useState('');
  const [rHosts, setRHosts] = useState('');
  const [rPaths, setRPaths] = useState('');
  const [rProfile, setRProfile] = useState('default');
  const [rRewriteHost, setRRewriteHost] = useState(false);
  const [rStrip, setRStrip] = useState('');
  const [modalErr, setModalErr] = useState<string | null>(null);

  useEffect(() => {
    if (cfg) {
      const cloned = structuredClone(cfg);
      setDraft(cloned);
      setTrustedProxiesText((cloned.identity?.trusted_proxies ?? []).join('\n'));
      setClientIPHeadersText((cloned.identity?.client_ip_headers ?? []).join(', '));
      setAllowedRedirectHostsText((cloned.server?.forward_auth?.allowed_redirect_hosts ?? []).join(', '));
    }
  }, [cfg]);

  if (!draft) return <Text c="dimmed">Loading routes and identity settings...</Text>;

  const routes = draft.server?.proxy?.routes ?? [];
  const profileNames = Array.from(
    new Set(['default', ...Object.keys(draft.policies?.profiles ?? {}), ...(rProfile ? [rProfile] : [])]),
  );
  const id: IdentityConfig = draft.identity ?? defaultIdentity();
  const fa: ForwardAuthConfig = draft.server?.forward_auth ?? defaultForwardAuth();
  const secretRefKind = id.trusted_secret_env
    ? 'identity.trusted_secret_env'
    : id.trusted_secret_file
      ? 'identity.trusted_secret_file'
      : null;

  const update = (fn: (c: AegisConfig) => void) => {
    const next = structuredClone(draft);
    if (!next.server.proxy) next.server.proxy = { routes: [] };
    if (!next.server.proxy.routes) next.server.proxy.routes = [];
    if (!next.server.forward_auth) next.server.forward_auth = defaultForwardAuth();
    if (!next.identity) next.identity = defaultIdentity();
    fn(next);
    setDraft(next);
  };

  const openAdd = () => {
    setEditIdx(null);
    setRName(`route-${routes.length + 1}`);
    setRUpstream('http://127.0.0.1:8081');
    setRHosts('');
    setRPaths('');
    setRProfile(profileNames[0] ?? 'default');
    setRRewriteHost(false);
    setRStrip('');
    setModalErr(null);
    open();
  };

  const openEdit = (idx: number) => {
    const r = routes[idx];
    setEditIdx(idx);
    setRName(r.name);
    setRUpstream(r.upstream);
    setRHosts((r.hosts ?? []).join(', '));
    setRPaths((r.paths ?? []).join(', '));
    setRProfile(r.profile || 'default');
    setRRewriteHost(Boolean(r.rewrite_host));
    setRStrip((r.strip_request_headers ?? []).join(', '));
    setModalErr(null);
    open();
  };

  const saveRoute = (e: React.FormEvent) => {
    e.preventDefault();
    const name = rName.trim();
    const upstream = rUpstream.trim();
    if (!name || !upstream) {
      setModalErr('Route name and upstream URL cannot be blank.');
      return;
    }
    const r: RouteConfig = {
      name,
      upstream,
      profile: rProfile.trim() || 'default',
    };
    if (rRewriteHost) r.rewrite_host = true;
    const strip = splitLinesOrCommas(rStrip);
    if (strip.length) r.strip_request_headers = strip;
    const hosts = splitLinesOrCommas(rHosts);
    const paths = splitLinesOrCommas(rPaths);
    if (hosts.length) r.hosts = hosts;
    if (paths.length) r.paths = paths;
    update((c) => {
      if (editIdx === null) c.server.proxy.routes.push(r);
      else c.server.proxy.routes[editIdx] = r;
    });
    close();
  };

  const moveRoute = (idx: number, delta: number) => {
    const target = idx + delta;
    if (target < 0 || target >= routes.length) return;
    update((c) => {
      const tmp = c.server.proxy.routes[idx];
      c.server.proxy.routes[idx] = c.server.proxy.routes[target];
      c.server.proxy.routes[target] = tmp;
    });
  };

  return (
    <Stack gap="md">
      <Group justify="space-between" align="center" wrap="wrap">
        <div>
          <Title order={2}>Routes &amp; Proxy Identity</Title>
          <Text size="sm" c="dimmed">
            Configure reverse-proxy upstreams, forward-auth redirects, trusted proxy CIDRs, and client metadata headers
          </Text>
        </div>
        <Group gap="xs">
          <Button variant="light" size="sm" loading={saving} leftSection={<IconCheck size={16} />} onClick={() => onValidate(draft)}>
            Validate
          </Button>
          <Button size="sm" color="teal" loading={saving} disabled={!canApply} leftSection={<IconDeviceFloppy size={16} />} onClick={() => onSave(draft)}>
            Save &amp; Apply
          </Button>
        </Group>
      </Group>

      <Card withBorder padding="md">
        <Group justify="space-between" mb="sm">
          <div>
            <Text fw={600}>Reverse-Proxy Routes (Evaluated Top-to-Bottom)</Text>
            <Text size="xs" c="dimmed">
              Mode: <Code>{draft.server.mode}</Code> · Empty hosts/paths match all traffic as a catch-all route.
            </Text>
          </div>
          <Button size="xs" leftSection={<IconPlus size={14} />} onClick={openAdd}>
            Add Route
          </Button>
        </Group>
        {routes.length === 0 ? (
          draft.server.mode !== 'forward-auth' ? (
            <Alert color="yellow" variant="light">
              No reverse-proxy routes configured. At least one route is required in <Code>{draft.server.mode}</Code> mode.
            </Alert>
          ) : (
            <Text size="sm" c="dimmed">No reverse-proxy routes configured (not required in forward-auth mode).</Text>
          )
        ) : (
          <Table.ScrollContainer minWidth={720}>
            <Table striped highlightOnHover verticalSpacing="xs">
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Name</Table.Th>
                  <Table.Th>Hosts</Table.Th>
                  <Table.Th>Paths</Table.Th>
                  <Table.Th>Upstream</Table.Th>
                  <Table.Th>Profile</Table.Th>
                  <Table.Th w={130}>Actions</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {routes.map((r, idx) => (
                  <Table.Tr key={`${r.name}-${idx}`}>
                    <Table.Td><Code>{r.name}</Code></Table.Td>
                    <Table.Td><Code>{r.hosts?.length ? r.hosts.join(', ') : '*'}</Code></Table.Td>
                    <Table.Td><Code>{r.paths?.length ? r.paths.join(', ') : '/*'}</Code></Table.Td>
                    <Table.Td><Code>{r.upstream}</Code></Table.Td>
                    <Table.Td><Badge size="xs" variant="light" color="indigo">{r.profile || 'default'}</Badge></Table.Td>
                    <Table.Td>
                      <Group gap={4}>
                        <ActionIcon aria-label="Move route up" size="sm" variant="subtle" disabled={idx === 0} onClick={() => moveRoute(idx, -1)}>
                          <IconArrowUp size={14} />
                        </ActionIcon>
                        <ActionIcon aria-label="Move route down" size="sm" variant="subtle" disabled={idx === routes.length - 1} onClick={() => moveRoute(idx, 1)}>
                          <IconArrowDown size={14} />
                        </ActionIcon>
                        <ActionIcon aria-label="Edit route" size="sm" variant="subtle" onClick={() => openEdit(idx)}>
                          <IconEdit size={14} />
                        </ActionIcon>
                        <ActionIcon aria-label="Delete route" size="sm" variant="subtle" color="red" onClick={() => update((c) => { c.server.proxy.routes.splice(idx, 1); })}>
                          <IconTrash size={14} />
                        </ActionIcon>
                      </Group>
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </Table.ScrollContainer>
        )}
      </Card>

      {draft.server.mode !== 'proxy' && (
        <Card withBorder padding="md">
          <Stack gap="sm">
            <div>
              <Text fw={600}>Forward-Auth Redirect Challenge Settings</Text>
              <Text size="xs" c="dimmed">
                Controls where unauthenticated browser requests redirect to solve challenges in <Code>{draft.server.mode}</Code> mode.
              </Text>
            </div>
            <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="md">
              <TextInput
                label="Auth Verification Path"
                value={fa.auth_path ?? '/_aegis/auth'}
                onChange={(e) => {
                  const v = e.currentTarget.value;
                  update((c) => { c.server.forward_auth.auth_path = v; });
                }}
              />
              <TextInput
                label="Challenge Base URL"
                placeholder="https://aegis.example.com"
                value={fa.challenge_base_url ?? ''}
                onChange={(e) => {
                  const v = e.currentTarget.value;
                  update((c) => { c.server.forward_auth.challenge_base_url = v; });
                }}
              />
            </SimpleGrid>
            <TextInput
              label="Allowed Redirect Hosts (comma-separated)"
              description="Explicit host allowlist permitted as post-challenge redirect targets (prevents open redirects)"
              placeholder="app.example.com, docs.example.com"
              value={allowedRedirectHostsText}
              onChange={(e) => {
                const raw = e.currentTarget.value;
                setAllowedRedirectHostsText(raw);
                update((c) => { c.server.forward_auth.allowed_redirect_hosts = splitLinesOrCommas(raw); });
              }}
            />
          </Stack>
        </Card>
      )}

      <Card withBorder padding="md">
        <Stack gap="md">
          <Group justify="space-between" align="center">
            <div>
              <Text fw={600}>Trusted Proxy Boundary &amp; Client Identity</Text>
              <Text size="xs" c="dimmed">
                Forwarding and metadata headers are only trusted from peers inside <Code>trusted_proxies</Code>.
              </Text>
            </div>
            <Badge variant="outline" color={id.proxy_protocol ? 'indigo' : 'gray'}>
              PROXY Protocol v2: {id.proxy_protocol ? 'Enabled (restart-only)' : 'Disabled (restart-only)'}
            </Badge>
          </Group>

          <Textarea
            label="Trusted Proxy CIDRs (one per line or comma-separated)"
            placeholder={'127.0.0.1/32\n::1/128\n10.0.0.0/8'}
            minRows={2}
            autosize
            styles={{ input: { fontFamily: 'var(--mantine-font-family-monospace)' } }}
            value={trustedProxiesText}
            onChange={(e) => {
              const raw = e.currentTarget.value;
              setTrustedProxiesText(raw);
              update((c) => { c.identity.trusted_proxies = splitLinesOrCommas(raw); });
            }}
          />

          <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="md">
            <TextInput
              label="Client IP Headers (ordered, comma-separated)"
              description="Checked before X-Forwarded-For from trusted proxies"
              placeholder="CF-Connecting-IP, X-Real-IP"
              value={clientIPHeadersText}
              onChange={(e) => {
                const raw = e.currentTarget.value;
                setClientIPHeadersText(raw);
                update((c) => { c.identity.client_ip_headers = splitLinesOrCommas(raw); });
              }}
            />
            <TextInput
              label="Trusted Secret Header Name"
              description={
                secretRefKind
                  ? `Active with ${secretRefKind} (preserved server-side)`
                  : 'Configure trusted_secret_env or trusted_secret_file in Raw YAML to enable'
              }
              placeholder="X-Edge-Secret"
              value={id.trusted_secret_header ?? ''}
              disabled={!secretRefKind}
              onChange={(e) => {
                const v = e.currentTarget.value;
                update((c) => { c.identity.trusted_secret_header = v; });
              }}
            />
          </SimpleGrid>

          {secretRefKind && (
            <Alert color="blue" variant="light">
              <Group justify="space-between" align="center" wrap="wrap">
                <Text size="xs">
                  Shared-secret reference <Code>{secretRefKind}</Code> is active and preserved server-side on Apply.
                </Text>
                <Button
                  size="xs"
                  variant="subtle"
                  color="red"
                  onClick={() => update((c) => {
                    c.identity.trusted_secret_header = '';
                    c.identity.trusted_secret_env = '';
                    c.identity.trusted_secret_file = '';
                  })}
                >
                  Disable Shared Secret
                </Button>
              </Group>
            </Alert>
          )}

          <SimpleGrid cols={{ base: 1, sm: 3 }} spacing="md">
            <TextInput
              label="Country Header"
              placeholder="CF-IPCountry"
              value={id.country_header ?? ''}
              onChange={(e) => {
                const v = e.currentTarget.value;
                update((c) => { c.identity.country_header = v; });
              }}
            />
            <TextInput
              label="ASN Header"
              placeholder="X-ASN"
              value={id.asn_header ?? ''}
              onChange={(e) => {
                const v = e.currentTarget.value;
                update((c) => { c.identity.asn_header = v; });
              }}
            />
            <TextInput
              label="JA4 Header"
              placeholder="X-JA4"
              value={id.ja4_header ?? ''}
              onChange={(e) => {
                const v = e.currentTarget.value;
                update((c) => { c.identity.ja4_header = v; });
              }}
            />
          </SimpleGrid>

          <SimpleGrid cols={{ base: 1, sm: 4 }} spacing="md">
            <NumberInput
              label="IPv4 Prefix Bits"
              min={8}
              max={32}
              allowDecimal={false}
              value={id.ipv4_prefix_bits}
              onChange={(v) => typeof v === 'number' && update((c) => { c.identity.ipv4_prefix_bits = v; })}
            />
            <NumberInput
              label="IPv6 Prefix Bits"
              min={16}
              max={64}
              allowDecimal={false}
              value={id.ipv6_prefix_bits}
              onChange={(v) => typeof v === 'number' && update((c) => { c.identity.ipv6_prefix_bits = v; })}
            />
            <TextInput
              label="GeoIP ASN MMDB Path"
              placeholder="/etc/aegis/GeoLite2-ASN.mmdb"
              value={id.geoip_asn_mmdb ?? ''}
              onChange={(e) => {
                const v = e.currentTarget.value;
                update((c) => { c.identity.geoip_asn_mmdb = v; });
              }}
            />
            <TextInput
              label="GeoIP Country MMDB Path"
              placeholder="/etc/aegis/GeoLite2-Country.mmdb"
              value={id.geoip_country_mmdb ?? ''}
              onChange={(e) => {
                const v = e.currentTarget.value;
                update((c) => { c.identity.geoip_country_mmdb = v; });
              }}
            />
          </SimpleGrid>
        </Stack>
      </Card>

      <Modal opened={modalOpen} onClose={close} title={editIdx === null ? 'Add Reverse-Proxy Route' : 'Edit Reverse-Proxy Route'} size="md">
        <form onSubmit={saveRoute}>
          <Stack gap="sm">
            {modalErr && <Alert color="red" variant="light">{modalErr}</Alert>}
            <TextInput label="Route Name" placeholder="web-app" value={rName} onChange={(e) => setRName(e.currentTarget.value)} required />
            <TextInput
              label="Upstream Origin URL"
              placeholder="http://127.0.0.1:8081"
              value={rUpstream}
              onChange={(e) => setRUpstream(e.currentTarget.value)}
              required
            />
            <TextInput
              label="Hosts (comma-separated exact hostnames or *)"
              description="Subdomain wildcards like *.example.com are not supported; leave empty to match all hosts"
              placeholder="app.example.com, api.example.com"
              value={rHosts}
              onChange={(e) => setRHosts(e.currentTarget.value)}
            />
            <TextInput
              label="Paths (comma-separated, empty for all)"
              placeholder="/, /api/*"
              value={rPaths}
              onChange={(e) => setRPaths(e.currentTarget.value)}
            />
            <Select
              label="Policy Profile"
              data={profileNames}
              value={rProfile}
              onChange={(v) => v && setRProfile(v)}
            />
            <Switch
              label="Rewrite outbound Host header to upstream host"
              description="Required when proxying to Host-routed platforms (Render, Fly, Cloud Run); also drops CF-Connecting-IP, CF-Connecting-IPv6 and True-Client-IP"
              checked={rRewriteHost}
              onChange={(e) => setRRewriteHost(e.currentTarget.checked)}
            />
            <TextInput
              label="Strip request headers (comma-separated, empty for none)"
              description="Header names removed before the request goes to the upstream"
              placeholder="X-Internal-Token"
              value={rStrip}
              onChange={(e) => setRStrip(e.currentTarget.value)}
            />
            <Group justify="flex-end" mt="sm">
              <Button variant="default" onClick={close}>Cancel</Button>
              <Button type="submit">Save Route</Button>
            </Group>
          </Stack>
        </form>
      </Modal>
    </Stack>
  );
}
