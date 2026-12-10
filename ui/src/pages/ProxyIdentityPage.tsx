import { useEffect, useState } from 'react';
import {
  Alert,
  Badge,
  Card,
  Code,
  Divider,
  Grid,
  Group,
  NumberInput,
  Paper,
  Select,
  SimpleGrid,
  Stack,
  Text,
  Textarea,
  TextInput,
} from '@mantine/core';
import { IconLock } from '@tabler/icons-react';
import { AegisConfig, ForwardAuthConfig, IdentityConfig } from '../api/configTypes';
import { FieldLabel } from '../components/FieldLabel';
import { ConfigPageHeader } from '../components/PageHeader';

interface Props {
  draft: AegisConfig | null;
  dirty: boolean;
  canApply: boolean;
  isAdmin?: boolean;
  saving: boolean;
  onChange: (updater: (c: AegisConfig) => void) => void;
  onSave: () => void;
  onValidate: () => void;
  onDiscard: () => void;
}

const splitLinesOrCommas = (s: string) =>
  s
    .split(/[\r\n,]+/)
    .map((x) => x.trim())
    .filter(Boolean);

const ASN_GEOIP_PRESETS = [
  { value: '', label: 'Off (headers or local file only)' },
  { value: 'iptoasn-asn', label: 'IPtoASN (Public Domain, updated daily)' },
  { value: 'origin-asn', label: 'Origin ASN (CC0 BGP origins, updated daily)' },
  { value: 'dbip-asn', label: 'DB-IP Lite ASN (CC BY 4.0, updated daily)' },
];

const COUNTRY_GEOIP_PRESETS = [
  { value: '', label: 'Off (headers or local file only)' },
  { value: 'iptoasn-country', label: 'IPtoASN Country (Public Domain, updated daily)' },
  { value: 'server-country', label: 'Server Country (CC0, updated daily)' },
  { value: 'dbip-country', label: 'DB-IP Lite Country (CC BY 4.0, updated daily)' },
];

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

export function ProxyIdentityPage({
  draft,
  dirty,
  canApply,
  isAdmin = true,
  saving,
  onChange,
  onSave,
  onValidate,
  onDiscard,
}: Props) {
  const [trustedProxiesText, setTrustedProxiesText] = useState('');
  const [clientIPHeadersText, setClientIPHeadersText] = useState('');
  const [allowedRedirectHostsText, setAllowedRedirectHostsText] = useState('');

  const proxyKey = (draft?.identity?.trusted_proxies ?? []).join('\n');
  const ipHeadersKey = (draft?.identity?.client_ip_headers ?? []).join(', ');
  const redirectHostsKey = (draft?.server?.forward_auth?.allowed_redirect_hosts ?? []).join(', ');

  useEffect(() => {
    setTrustedProxiesText((prev) => (splitLinesOrCommas(prev).join('\n') === proxyKey ? prev : proxyKey));
  }, [proxyKey]);

  useEffect(() => {
    setClientIPHeadersText((prev) => (splitLinesOrCommas(prev).join(', ') === ipHeadersKey ? prev : ipHeadersKey));
  }, [ipHeadersKey]);

  useEffect(() => {
    setAllowedRedirectHostsText((prev) =>
      splitLinesOrCommas(prev).join(', ') === redirectHostsKey ? prev : redirectHostsKey,
    );
  }, [redirectHostsKey]);

  if (!draft) return <Text c="dimmed">Loading proxy and identity settings...</Text>;

  const id: IdentityConfig = draft.identity ?? defaultIdentity();
  const fa: ForwardAuthConfig = draft.server?.forward_auth ?? defaultForwardAuth();
  const secretRefKind = id.trusted_secret_env
    ? 'identity.trusted_secret_env'
    : id.trusted_secret_file
      ? 'identity.trusted_secret_file'
      : null;

  const updateIdentity = (fn: (i: IdentityConfig) => void) => {
    onChange((c) => {
      if (!c.identity) c.identity = defaultIdentity();
      fn(c.identity);
    });
  };

  const updateForwardAuth = (fn: (f: ForwardAuthConfig) => void) => {
    onChange((c) => {
      if (!c.server.forward_auth) c.server.forward_auth = defaultForwardAuth();
      fn(c.server.forward_auth);
    });
  };

  return (
    <Stack gap="md">
      <ConfigPageHeader
        title="Proxy & Identity"
        description="Which upstream proxies Aegis trusts and how it reads visitor IPs and metadata."
        dirty={dirty}
        canApply={canApply}
        canValidate={isAdmin}
        saving={saving}
        onValidate={onValidate}
        onSave={onSave}
        onDiscard={onDiscard}
      />

      {draft.server.mode !== 'proxy' && (
        <Card withBorder padding="md">
          <Stack gap="sm">
            <div>
              <Text fw={600}>Forward-auth redirects</Text>
              <Text size="xs" c="dimmed">
                Where browsers go to solve challenges in <Code>{draft.server.mode}</Code> mode.
              </Text>
            </div>
            <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="md">
              <TextInput
                label={<FieldLabel label="Auth path" tip="Path your proxy calls to ask Aegis whether a request is allowed." />}
                value={fa.auth_path ?? '/_aegis/auth'}
                onChange={(e) => {
                  const v = e.currentTarget.value;
                  updateForwardAuth((f) => {
                    f.auth_path = v;
                  });
                }}
              />
              <TextInput
                label={<FieldLabel label="Challenge URL" tip="Public base URL where browsers are sent to solve challenges." />}
                placeholder="https://aegis.example.com"
                value={fa.challenge_base_url ?? ''}
                onChange={(e) => {
                  const v = e.currentTarget.value;
                  updateForwardAuth((f) => {
                    f.challenge_base_url = v;
                  });
                }}
              />
            </SimpleGrid>
            <TextInput
              label={
                <FieldLabel
                  label="Allowed redirect hosts"
                  tip="Hostnames browsers may return to after passing a challenge. Prevents open redirects. Separate multiple hosts with commas."
                />
              }
              placeholder="app.example.com, docs.example.com"
              value={allowedRedirectHostsText}
              onChange={(e) => {
                const raw = e.currentTarget.value;
                setAllowedRedirectHostsText(raw);
                updateForwardAuth((f) => {
                  f.allowed_redirect_hosts = splitLinesOrCommas(raw);
                });
              }}
            />
          </Stack>
        </Card>
      )}

      <Card withBorder padding="md">
        <Stack gap="md">
          <div>
            <Text fw={600}>Trusted proxies</Text>
            <Text size="xs" c="dimmed">
              Only proxies listed here can pass visitor IP and metadata headers. Headers from any other sender are stripped.
            </Text>
          </div>

          <Grid gutter="md">
            <Grid.Col span={{ base: 12, md: 7 }}>
              <Textarea
                label={
                  <FieldLabel
                    label="Proxy CIDRs"
                    tip="IPs or subnets of proxies in front of Aegis, such as Cloudflare, nginx, or a load balancer. Enter one per line or separate with commas."
                  />
                }
                placeholder={'127.0.0.1/32\n::1/128\n10.0.0.0/8'}
                minRows={4}
                autosize
                styles={{ input: { fontFamily: 'var(--mantine-font-family-monospace)' } }}
                value={trustedProxiesText}
                onChange={(e) => {
                  const raw = e.currentTarget.value;
                  setTrustedProxiesText(raw);
                  updateIdentity((i) => {
                    i.trusted_proxies = splitLinesOrCommas(raw);
                  });
                }}
              />
            </Grid.Col>

            <Grid.Col span={{ base: 12, md: 5 }}>
              <Stack gap="sm">
                <TextInput
                  label={
                    <FieldLabel
                      label="Secret header"
                      tip="Optional header a trusted proxy must send with a shared secret. Set trusted_secret_env or trusted_secret_file in aegis.yaml on the server to turn this on."
                    />
                  }
                  placeholder="X-Edge-Secret"
                  value={id.trusted_secret_header ?? ''}
                  disabled={!secretRefKind}
                  rightSectionWidth={96}
                  rightSection={
                    <Badge size="xs" variant="light" color={secretRefKind ? 'teal' : 'gray'}>
                      {secretRefKind ? 'Active' : 'Server only'}
                    </Badge>
                  }
                  onChange={(e) => {
                    const v = e.currentTarget.value;
                    updateIdentity((i) => {
                      i.trusted_secret_header = v;
                    });
                  }}
                />

                {secretRefKind && (
                  <Alert color="blue" variant="light" py="xs">
                    <Text size="xs">
                      Secret source: <Code>{secretRefKind}</Code>. Change or remove in <Code>aegis.yaml</Code> on the server.
                    </Text>
                  </Alert>
                )}

                <Paper withBorder p="xs" radius="md">
                  <Group justify="space-between" align="center" gap="xs">
                    <Text size="sm" fw={500}>
                      <FieldLabel
                        label="PROXY protocol v2"
                        tip="Reads the client IP from a PROXY protocol v2 binary header sent by a trusted proxy. Change identity.proxy_protocol in aegis.yaml on the server and restart Aegis."
                      />
                    </Text>
                    <Group gap="xs">
                      <Badge size="xs" variant="light" color={id.proxy_protocol ? 'indigo' : 'gray'}>
                        {id.proxy_protocol ? 'Enabled' : 'Disabled'}
                      </Badge>
                      <Text size="xs" c="dimmed">
                        Restart only
                      </Text>
                    </Group>
                  </Group>
                </Paper>
              </Stack>
            </Grid.Col>
          </Grid>
        </Stack>
      </Card>

      <Card withBorder padding="md">
        <Stack gap="md">
          <div>
            <Text fw={600}>Visitor IP &amp; subnets</Text>
            <Text size="xs" c="dimmed">
              How Aegis reads the visitor IP and groups nearby addresses for rate limits and prefix bans.
            </Text>
          </div>

          <Grid gutter="md">
            <Grid.Col span={{ base: 12, sm: 6 }}>
              <TextInput
                label={
                  <FieldLabel
                    label="Client IP headers"
                    tip="Single-IP headers checked in order before X-Forwarded-For, such as CF-Connecting-IP or X-Real-IP. Separate multiple headers with commas."
                  />
                }
                placeholder="CF-Connecting-IP, X-Real-IP"
                value={clientIPHeadersText}
                onChange={(e) => {
                  const raw = e.currentTarget.value;
                  setClientIPHeadersText(raw);
                  updateIdentity((i) => {
                    i.client_ip_headers = splitLinesOrCommas(raw);
                  });
                }}
              />
            </Grid.Col>
            <Grid.Col span={{ base: 6, sm: 3 }}>
              <NumberInput
                label={
                  <FieldLabel
                    label="IPv4 subnet"
                    tip="Groups IPv4 addresses into this CIDR prefix for rate limits and prefix bans. Default is /24."
                  />
                }
                prefix="/"
                min={8}
                max={32}
                allowDecimal={false}
                value={id.ipv4_prefix_bits}
                onChange={(v) =>
                  typeof v === 'number' &&
                  updateIdentity((i) => {
                    i.ipv4_prefix_bits = v;
                  })
                }
              />
            </Grid.Col>
            <Grid.Col span={{ base: 6, sm: 3 }}>
              <NumberInput
                label={
                  <FieldLabel
                    label="IPv6 subnet"
                    tip="Groups IPv6 addresses into this CIDR prefix so /64 rotation cannot bypass limits. Default is /56, maximum /64."
                  />
                }
                prefix="/"
                min={16}
                max={64}
                allowDecimal={false}
                value={id.ipv6_prefix_bits}
                onChange={(v) =>
                  typeof v === 'number' &&
                  updateIdentity((i) => {
                    i.ipv6_prefix_bits = v;
                  })
                }
              />
            </Grid.Col>
          </Grid>
        </Stack>
      </Card>

      <Card withBorder padding="md">
        <Stack gap="md">
          <div>
            <Text fw={600}>Visitor metadata</Text>
            <Text size="xs" c="dimmed">
              Optional country, ASN, and TLS fingerprint values used in policy rules and logs.
            </Text>
          </div>

          <Stack gap="xs">
            <Text size="xs" fw={600} c="dimmed" tt="uppercase">
              From proxy headers
            </Text>
            <SimpleGrid cols={{ base: 1, sm: 3 }} spacing="md">
              <TextInput
                label={<FieldLabel label="Country header" tip="Header from a trusted proxy with a two-letter ISO country code." />}
                placeholder="CF-IPCountry"
                value={id.country_header ?? ''}
                onChange={(e) => {
                  const v = e.currentTarget.value;
                  updateIdentity((i) => {
                    i.country_header = v;
                  });
                }}
              />
              <TextInput
                label={<FieldLabel label="ASN header" tip="Header from a trusted proxy with the visitor's Autonomous System Number." />}
                placeholder="X-ASN"
                value={id.asn_header ?? ''}
                onChange={(e) => {
                  const v = e.currentTarget.value;
                  updateIdentity((i) => {
                    i.asn_header = v;
                  });
                }}
              />
              <TextInput
                label={<FieldLabel label="JA4 header" tip="TLS fingerprint header from a trusted proxy. Ignored when Aegis terminates TLS itself." />}
                placeholder="X-JA4"
                value={id.ja4_header ?? ''}
                onChange={(e) => {
                  const v = e.currentTarget.value;
                  updateIdentity((i) => {
                    i.ja4_header = v;
                  });
                }}
              />
            </SimpleGrid>
          </Stack>

          <Divider />

          <Stack gap="xs">
            <div>
              <Text size="xs" fw={600} c="dimmed" tt="uppercase">
                Automatic IP databases (in memory, no files to manage)
              </Text>
              <Text size="xs" c="dimmed">
                Aegis downloads the selected MMDB into memory and refreshes it daily. Used for both web visits and ingested router logs when no proxy header supplies ASN or country.
              </Text>
            </div>
            <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="md">
              <Select
                label={
                  <FieldLabel
                    label="Auto-fetched ASN database"
                    tip="Downloads an open ASN MMDB into memory and refreshes it daily. No API key or file management needed."
                  />
                }
                data={ASN_GEOIP_PRESETS}
                value={id.geoip?.asn?.preset ?? ''}
                disabled={Boolean(id.geoip_asn_mmdb || id.geoip?.asn?.url)}
                description={
                  id.geoip_asn_mmdb
                    ? 'Disabled while a local ASN file is set below'
                    : id.geoip?.asn?.url
                      ? `Using server-only custom URL: ${id.geoip.asn.url}`
                      : undefined
                }
                onChange={(val) => {
                  const preset = val ?? '';
                  updateIdentity((i) => {
                    const nextGeo = { ...(i.geoip ?? {}) };
                    if (preset) {
                      nextGeo.asn = { ...(nextGeo.asn ?? {}), preset };
                    } else {
                      delete nextGeo.asn;
                    }
                    i.geoip = Object.keys(nextGeo).length > 0 ? nextGeo : undefined;
                  });
                }}
              />
              <Select
                label={
                  <FieldLabel
                    label="Auto-fetched Country database"
                    tip="Downloads an open Country MMDB into memory and refreshes it daily. Useful for router logs and direct traffic without a proxy country header."
                  />
                }
                data={COUNTRY_GEOIP_PRESETS}
                value={id.geoip?.country?.preset ?? ''}
                disabled={Boolean(id.geoip_country_mmdb || id.geoip?.country?.url)}
                description={
                  id.geoip_country_mmdb
                    ? 'Disabled while a local Country file is set below'
                    : id.geoip?.country?.url
                      ? `Using server-only custom URL: ${id.geoip.country.url}`
                      : undefined
                }
                onChange={(val) => {
                  const preset = val ?? '';
                  updateIdentity((i) => {
                    const nextGeo = { ...(i.geoip ?? {}) };
                    if (preset) {
                      nextGeo.country = { ...(nextGeo.country ?? {}), preset };
                    } else {
                      delete nextGeo.country;
                    }
                    i.geoip = Object.keys(nextGeo).length > 0 ? nextGeo : undefined;
                  });
                }}
              />
            </SimpleGrid>
          </Stack>

          <Divider />

          <Stack gap="xs">
            <Text size="xs" fw={600} c="dimmed" tt="uppercase">
              From local GeoIP files (server-only)
            </Text>
            <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="md">
              <TextInput
                label={
                  <FieldLabel
                    label="Country database"
                    tip="Path to a local MaxMind Country MMDB file used when no country header is sent."
                  />
                }
                description="Change in aegis.yaml on the server"
                placeholder="(not set)"
                value={id.geoip_country_mmdb ?? ''}
                disabled
                rightSection={<IconLock size={14} />}
              />
              <TextInput
                label={
                  <FieldLabel
                    label="ASN database"
                    tip="Path to a local MaxMind ASN MMDB file used when no ASN header is sent."
                  />
                }
                description="Change in aegis.yaml on the server"
                placeholder="(not set)"
                value={id.geoip_asn_mmdb ?? ''}
                disabled
                rightSection={<IconLock size={14} />}
              />
            </SimpleGrid>
          </Stack>
        </Stack>
      </Card>
    </Stack>
  );
}
