import { useEffect, useState } from 'react';
import {
  Alert,
  Badge,
  Code,
  Divider,
  Grid,
  Group,
  NumberInput,
  Select,
  SimpleGrid,
  Stack,
  Switch,
  Text,
  Textarea,
  TextInput,
} from '@mantine/core';
import { IconLock } from '@tabler/icons-react';
import { AegisConfig, ForwardAuthConfig, IdentityConfig, ReputationConfig } from '../api/configTypes';
import { FieldLabel } from '../components/FieldLabel';
import { ConfigPageHeader } from '../components/PageHeader';
import { GroupHeading, SectionCard, StatusBadge } from '../components/ui';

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

const defaultReputation = (): ReputationConfig => ({
  enabled: true,
  share: true,
  share_eu_ips: false,
  window: '24h',
  max_ips: 10000,
  max_asns: 2048,
  never_report: [],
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
  const [neverReportText, setNeverReportText] = useState('');

  const proxyKey = (draft?.identity?.trusted_proxies ?? []).join('\n');
  const ipHeadersKey = (draft?.identity?.client_ip_headers ?? []).join(', ');
  const redirectHostsKey = (draft?.server?.forward_auth?.allowed_redirect_hosts ?? []).join(', ');
  const neverReportKey = (draft?.reputation?.never_report ?? []).join('\n');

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

  useEffect(() => {
    setNeverReportText((prev) => (splitLinesOrCommas(prev).join('\n') === neverReportKey ? prev : neverReportKey));
  }, [neverReportKey]);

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
    <div className="aegis-page">
      <ConfigPageHeader
        title="Proxy & identity"
        description="Which upstream proxies Aegis trusts and how it reads visitor IPs, networks, and countries."
        dirty={dirty}
        canApply={canApply}
        canValidate={isAdmin}
        saving={saving}
        onValidate={onValidate}
        onSave={onSave}
        onDiscard={onDiscard}
      />

      {draft.server.mode !== 'proxy' && (
        <SectionCard
          title="Forward-auth redirects"
          description={
            <>
              Where browsers go to solve challenges in <Code>{draft.server.mode}</Code> mode.
            </>
          }
        >
          <Stack gap="sm">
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
                  tip="Hostnames browsers may return to after passing a challenge (prevents open redirects). Separate with commas."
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
        </SectionCard>
      )}

      <SectionCard
        title="Trusted proxies"
        description="Only proxies listed here can pass visitor IP and metadata headers. Headers from any other sender are stripped."
      >
        <Grid gutter="md">
          <Grid.Col span={{ base: 12, md: 7 }}>
            <Textarea
              label={
                <FieldLabel
                  label="Proxy IPs / CIDRs"
                  tip="IPs or subnets of proxies in front of Aegis (Cloudflare, nginx, load balancer). One per line or comma-separated."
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
                    label="Shared secret header"
                    tip="Optional header a trusted proxy must send with a shared secret. Set trusted_secret_env or trusted_secret_file in aegis.yaml."
                  />
                }
                placeholder="X-Edge-Secret"
                value={id.trusted_secret_header ?? ''}
                disabled={!secretRefKind}
                rightSectionWidth={96}
                rightSection={
                  <Badge size="xs" variant={secretRefKind ? 'light' : 'default'} color={secretRefKind ? 'teal' : 'gray'}>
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

              <div className="aegis-banner-row">
                <Group justify="space-between" align="center" gap="xs">
                  <Text size="sm" fw={500}>
                    <FieldLabel
                      label="PROXY protocol v2"
                      tip="Reads client IP from a PROXY protocol v2 binary header. Set identity.proxy_protocol in aegis.yaml and restart."
                    />
                  </Text>
                  <Group gap="xs">
                    <StatusBadge size="xs" tone={id.proxy_protocol ? 'active' : 'off'}>
                      {id.proxy_protocol ? 'On' : 'Off'}
                    </StatusBadge>
                    <Text size="xs" c="dimmed">
                      Restart only
                    </Text>
                  </Group>
                </Group>
              </div>
            </Stack>
          </Grid.Col>
        </Grid>
      </SectionCard>

      <SectionCard
        title="Visitor IP & subnets"
        description="How Aegis extracts the visitor IP and groups nearby addresses for rate limits and prefix bans."
      >
        <Grid gutter="md">
          <Grid.Col span={{ base: 12, sm: 6 }}>
            <TextInput
              label={
                <FieldLabel
                  label="Client IP headers"
                  tip="Single-IP headers checked in order before X-Forwarded-For (for example CF-Connecting-IP, X-Real-IP)."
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
              label={<FieldLabel label="IPv4 subnet" tip="Groups IPv4 addresses into this prefix for rate limits and prefix bans (default /24)." />}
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
              label={<FieldLabel label="IPv6 subnet" tip="Groups IPv6 addresses into this prefix so /64 rotation cannot evade limits (default /56)." />}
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
      </SectionCard>

      <SectionCard
        title="Visitor network & country lookup"
        description="Optional country, network (ASN), and TLS fingerprint metadata used in rules, charts, and event logs."
      >
        <Stack gap="md">
          <Stack gap="xs">
            <GroupHeading>From proxy headers</GroupHeading>
            <SimpleGrid cols={{ base: 1, sm: 3 }} spacing="md">
              <TextInput
                label={<FieldLabel label="Country header" tip="Header from a trusted proxy with a two-letter country code." />}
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
                label={<FieldLabel label="JA4 header" tip="TLS fingerprint header from a trusted proxy. Ignored when Aegis terminates TLS." />}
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
              <GroupHeading>Automatic IP databases (in memory)</GroupHeading>
              <Text size="xs" c="dimmed" mt={4}>
                Downloads open GeoIP databases into memory and refreshes daily for both web traffic and router logs when no proxy header provides them.
              </Text>
            </div>
            <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="md">
              <Select
                label={<FieldLabel label="Auto-fetched ASN database" tip="Refreshes daily in memory; no API key or local files required." />}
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
                    if (preset) nextGeo.asn = { ...(nextGeo.asn ?? {}), preset };
                    else delete nextGeo.asn;
                    i.geoip = Object.keys(nextGeo).length > 0 ? nextGeo : undefined;
                  });
                }}
              />
              <Select
                label={<FieldLabel label="Auto-fetched Country database" tip="Refreshes daily in memory for direct traffic and router logs." />}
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
                    if (preset) nextGeo.country = { ...(nextGeo.country ?? {}), preset };
                    else delete nextGeo.country;
                    i.geoip = Object.keys(nextGeo).length > 0 ? nextGeo : undefined;
                  });
                }}
              />
            </SimpleGrid>
          </Stack>

          <Divider />

          <Stack gap="xs">
            <GroupHeading>Local GeoIP files (server-only)</GroupHeading>
            <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="md">
              <TextInput
                label={<FieldLabel label="Country database" tip="Path to a local MaxMind Country MMDB file." />}
                description="Change in aegis.yaml on the server."
                placeholder="(not set)"
                value={id.geoip_country_mmdb ?? ''}
                disabled
                rightSection={<IconLock size={14} />}
              />
              <TextInput
                label={<FieldLabel label="ASN database" tip="Path to a local MaxMind ASN MMDB file." />}
                description="Change in aegis.yaml on the server."
                placeholder="(not set)"
                value={id.geoip_asn_mmdb ?? ''}
                disabled
                rightSection={<IconLock size={14} />}
              />
            </SimpleGrid>
          </Stack>
        </Stack>
      </SectionCard>

      {(() => {
        const rep = draft.reputation ?? defaultReputation();
        const updateRep = (fn: (r: ReputationConfig) => void) =>
          onChange((c) => {
            if (!c.reputation) c.reputation = defaultReputation();
            fn(c.reputation);
          });
        const hubConfigured = Boolean(rep.hub_url?.trim());
        const statusTone = !rep.enabled || !rep.share ? 'off' : hubConfigured ? 'active' : 'neutral';
        const statusLabel = !rep.enabled
          ? 'Disabled'
          : !rep.share
            ? 'Opted out'
            : hubConfigured
              ? 'Sharing'
              : 'Idle — no hub set';
        return (
          <SectionCard
            title="Community threat sharing"
            description="Controls whether confirmed bad IP addresses and networks (ASNs) noted by this node may be shared with a central reputation hub. Only offending IPs/prefixes, ASNs, generic signal kinds, and counts are ever sent — never URLs, headers, user agents, cookies, or site domains."
            rightSection={<StatusBadge tone={statusTone}>{statusLabel}</StatusBadge>}
          >
            <Stack gap="md">
              <Switch
                label="Share confirmed bad IPs and ASNs with the configured hub"
                description={
                  hubConfigured
                    ? 'Applies live when saved. Turn off to opt out of all outbound sharing.'
                    : 'Applies live when saved. Nothing leaves this server while hub_url is empty.'
                }
                checked={rep.share}
                disabled={!rep.enabled}
                onChange={(e) => {
                  const checked = e.currentTarget.checked;
                  updateRep((r) => {
                    r.share = checked;
                  });
                }}
              />

              <Switch
                label="Include EU/EEA, UK, and Switzerland residential IPs"
                description="Off by default: non-EU IPs, worldwide hosting/datacenter IPs, and ASN totals still share automatically, while EU/EEA/UK/CH and unknown-country residential IPs stay local. Enable only if you confirm you are the Data Controller with a lawful basis under GDPR and accept compliance responsibility under the hub service terms."
                checked={Boolean(rep.share_eu_ips)}
                disabled={!rep.enabled || !rep.share}
                onChange={(e) => {
                  const checked = e.currentTarget.checked;
                  updateRep((r) => {
                    r.share_eu_ips = checked;
                  });
                }}
              />

              <Divider />

              <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="md">
                <Textarea
                  label={<FieldLabel label="Never note or share (CIDRs)" tip="Addresses or subnets excluded from reputation collection (e.g. your offices). Private, trusted proxy, and Cloudflare ranges are always excluded. Takes effect on restart." />}
                  placeholder="203.0.113.0/24"
                  autosize
                  minRows={2}
                  maxRows={5}
                  disabled={!rep.enabled}
                  value={neverReportText}
                  onChange={(e) => {
                    const raw = e.currentTarget.value;
                    setNeverReportText(raw);
                    updateRep((r) => {
                      r.never_report = splitLinesOrCommas(raw);
                    });
                  }}
                />
                <TextInput
                  label={<FieldLabel label="Hub URL (server-only)" tip="Configured in aegis.yaml on the server so a Console login cannot redirect outbound sharing." />}
                  description="Change in aegis.yaml on the server."
                  placeholder="(not configured — nothing leaves this server)"
                  value={rep.hub_url ?? ''}
                  disabled
                  rightSection={<IconLock size={14} />}
                />
              </SimpleGrid>
            </Stack>
          </SectionCard>
        );
      })()}
    </div>
  );
}
