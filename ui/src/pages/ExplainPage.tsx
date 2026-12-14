import { useEffect, useState } from 'react';
import {
  Alert,
  Badge,
  Button,
  Code,
  Divider,
  Group,
  NumberInput,
  Select,
  SimpleGrid,
  Stack,
  Text,
  TextInput,
  Timeline,
} from '@mantine/core';
import { IconPlayerPlay } from '@tabler/icons-react';
import { api, actionColor, DecisionResult, ExplainRequest } from '../api/client';
import { FieldLabel } from '../components/FieldLabel';
import { PageHeader } from '../components/PageHeader';
import { EmptyState, SectionCard, StatusBadge } from '../components/ui';

interface Props {
  routeNames: string[];
  profileNames: string[];
  prefill: Partial<ExplainRequest> | null;
  onConsumePrefill: () => void;
}

export function ExplainPage({ routeNames, profileNames, prefill, onConsumePrefill }: Props) {
  const [clientIP, setClientIP] = useState('203.0.113.10');
  const [method, setMethod] = useState('GET');
  const [path, setPath] = useState('/');
  const [host, setHost] = useState('');
  const [userAgent, setUserAgent] = useState('Mozilla/5.0');
  const [asn, setAsn] = useState<string | number>('');
  const [country, setCountry] = useState('');
  const [ja4, setJa4] = useState('');
  const [route, setRoute] = useState('');
  const [profile, setProfile] = useState('');

  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [result, setResult] = useState<DecisionResult | null>(null);

  useEffect(() => {
    if (!prefill) return;
    if (prefill.client_ip) setClientIP(prefill.client_ip);
    if (prefill.method) setMethod(prefill.method);
    if (prefill.path) setPath(prefill.path);
    if (prefill.host !== undefined) setHost(prefill.host);
    if (prefill.user_agent !== undefined) setUserAgent(prefill.user_agent);
    setAsn(prefill.asn ?? '');
    setCountry(prefill.country ?? '');
    setJa4(prefill.ja4 ?? '');
    setRoute(prefill.route ?? '');
    setProfile(prefill.profile ?? '');
    setResult(null);
    onConsumePrefill();
  }, [prefill, onConsumePrefill]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setErr(null);
    try {
      const res = await api.explain({
        client_ip: clientIP.trim(),
        method,
        path: path.trim() || '/',
        host: host.trim() || undefined,
        user_agent: userAgent.trim() || undefined,
        asn: typeof asn === 'number' && asn > 0 ? asn : undefined,
        country: country.trim() || undefined,
        ja4: ja4.trim() || undefined,
        route: route.trim() || undefined,
        profile: profile.trim() || undefined,
      });
      setResult(res);
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
      setResult(null);
    } finally {
      setLoading(false);
    }
  };

  const actionTone = (a: string) => (a === 'allow' ? 'allow' : a === 'deny' ? 'block' : a === 'challenge' ? 'challenge' : 'neutral');

  return (
    <div className="aegis-page">
      <PageHeader
        title="Test request"
        description="Simulate a request against your live IP lists, rules, and scoring without affecting counters or bans."
      />

      <SectionCard title="Request details">
        <form onSubmit={handleSubmit}>
          <Stack gap="sm">
            <SimpleGrid cols={{ base: 1, sm: 3 }} spacing="sm">
              <TextInput
                label={<FieldLabel label="Client IP" tip="Visitor IPv4 or IPv6 address to simulate." />}
                value={clientIP}
                onChange={(e) => setClientIP(e.currentTarget.value)}
                required
              />
              <Select
                label="Method"
                data={['GET', 'POST', 'HEAD', 'PUT', 'DELETE', 'OPTIONS']}
                value={method}
                allowDeselect={false}
                onChange={(v) => setMethod(v ?? 'GET')}
              />
              <TextInput label="Path" value={path} onChange={(e) => setPath(e.currentTarget.value)} />
            </SimpleGrid>
            <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="sm">
              <TextInput label="User-Agent" value={userAgent} onChange={(e) => setUserAgent(e.currentTarget.value)} />
              <TextInput
                label={<FieldLabel label="Host" tip="Optional Host header used to match a route when Route is left blank." />}
                placeholder="example.com"
                value={host}
                onChange={(e) => setHost(e.currentTarget.value)}
              />
            </SimpleGrid>

            <Divider label="Optional overrides" labelPosition="left" mt="xs" />

            <SimpleGrid cols={{ base: 1, sm: 5 }} spacing="sm">
              <Select
                label={<FieldLabel label="Route" tip="Evaluate against a specific configured route." />}
                placeholder="Auto"
                clearable
                data={routeNames}
                value={route || null}
                onChange={(v) => setRoute(v ?? '')}
              />
              <Select
                label={<FieldLabel label="Profile" tip="Override the profile to test." />}
                placeholder="From route"
                clearable
                data={profileNames}
                value={profile || null}
                onChange={(v) => setProfile(v ?? '')}
              />
              <NumberInput label="ASN" placeholder="15169" min={0} value={asn} onChange={setAsn} hideControls />
              <TextInput label="Country" placeholder="US" maxLength={2} value={country} onChange={(e) => setCountry(e.currentTarget.value)} />
              <TextInput label="JA4" placeholder="t13d1516h2_..." value={ja4} onChange={(e) => setJa4(e.currentTarget.value)} />
            </SimpleGrid>
            <Group justify="flex-end" mt="xs">
              <Button type="submit" loading={loading} leftSection={<IconPlayerPlay size={15} />}>
                Run simulation
              </Button>
            </Group>
          </Stack>
        </form>
      </SectionCard>

      {err && (
        <Alert color="red" title="Simulation failed">
          {err}
        </Alert>
      )}

      {result && (
        <SectionCard
          title="Simulation result"
          rightSection={
            <Group gap="xs" wrap="wrap">
              <StatusBadge tone={actionTone(result.action)}>
                {result.action === 'deny' ? 'Block (403)' : result.action === 'allow' ? 'Allow' : result.action === 'challenge' ? 'Challenge' : result.action}
              </StatusBadge>
              <Badge size="sm" variant="default">
                Score: {result.score}
              </Badge>
              {result.difficulty ? (
                <Badge size="sm" variant="default">
                  PoW: {result.difficulty} bits
                </Badge>
              ) : null}
              <Badge size="sm" variant="default">
                {result.mode === 'shadow' ? 'Watch only' : 'Enforce'}
              </Badge>
              {result.reason && <Code>{result.reason}</Code>}
            </Group>
          }
        >
          {!result.audit || result.audit.length === 0 ? (
            <EmptyState title="No rules or IP lists matched" description="The request passed with score 0." />
          ) : (
            <Timeline active={result.audit.length} bulletSize={16} lineWidth={2}>
              {result.audit.map((step, i) => (
                <Timeline.Item
                  key={i}
                  title={
                    <Group gap="xs" wrap="wrap">
                      <Text size="sm" fw={600}>
                        {step.provider}
                        {step.rule_id ? ` · ${step.rule_id}` : ''}
                      </Text>
                      {step.delta !== 0 && (
                        <Badge size="xs" variant="light" color={step.delta > 0 ? 'yellow' : 'teal'}>
                          {step.delta > 0 ? `+${step.delta}` : step.delta}
                        </Badge>
                      )}
                      {step.action && (
                        <Badge size="xs" color={actionColor(step.action)} variant="light">
                          {step.action}
                        </Badge>
                      )}
                      {step.tags?.map((t) => (
                        <Badge key={t} size="xs" variant="default">
                          {t}
                        </Badge>
                      ))}
                      {step.error && (
                        <StatusBadge size="xs" tone="error">
                          Error
                        </StatusBadge>
                      )}
                    </Group>
                  }
                >
                  {step.reason && (
                    <Text size="xs" c="dimmed" mt={2}>
                      {step.reason}
                    </Text>
                  )}
                  {step.error && (
                    <Text size="xs" c="red" mt={2}>
                      {step.error}
                    </Text>
                  )}
                </Timeline.Item>
              ))}
            </Timeline>
          )}
        </SectionCard>
      )}
    </div>
  );
}
