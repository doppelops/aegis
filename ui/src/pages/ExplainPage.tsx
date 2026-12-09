import { useState } from 'react';
import {
  Alert,
  Badge,
  Button,
  Card,
  Code,
  Group,
  NumberInput,
  Select,
  SimpleGrid,
  Stack,
  Text,
  TextInput,
  Timeline,
  Title,
} from '@mantine/core';
import { IconPlayerPlay } from '@tabler/icons-react';
import { api, actionColor, DecisionResult } from '../api/client';

export function ExplainPage() {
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

  return (
    <Stack gap="md">
      <div>
        <Title order={2}>Explain Debugger</Title>
        <Text size="sm" c="dimmed">
          Dry-run any synthetic request through Aegis&apos;s live feeds, policies, and scoring engine (zero bucket side effects)
        </Text>
      </div>

      <Card withBorder padding="md">
        <form onSubmit={handleSubmit}>
          <Stack gap="sm">
            <SimpleGrid cols={{ base: 1, sm: 3 }} spacing="sm">
              <TextInput
                label="Client IP"
                value={clientIP}
                onChange={(e) => setClientIP(e.currentTarget.value)}
                required
              />
              <Select
                label="HTTP Method"
                data={['GET', 'POST', 'HEAD', 'PUT', 'DELETE', 'OPTIONS']}
                value={method}
                onChange={(v) => setMethod(v ?? 'GET')}
              />
              <TextInput label="Path" value={path} onChange={(e) => setPath(e.currentTarget.value)} />
            </SimpleGrid>
            <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="sm">
              <TextInput label="User-Agent" value={userAgent} onChange={(e) => setUserAgent(e.currentTarget.value)} />
              <TextInput label="Host (optional)" placeholder="example.com" value={host} onChange={(e) => setHost(e.currentTarget.value)} />
            </SimpleGrid>
            <SimpleGrid cols={{ base: 1, sm: 5 }} spacing="sm">
              <NumberInput label="ASN (optional)" placeholder="15169" min={0} value={asn} onChange={setAsn} hideControls />
              <TextInput label="Country (optional)" placeholder="US" maxLength={2} value={country} onChange={(e) => setCountry(e.currentTarget.value)} />
              <TextInput label="JA4 (optional)" placeholder="t13d1516h2_..." value={ja4} onChange={(e) => setJa4(e.currentTarget.value)} />
              <TextInput label="Route (optional)" placeholder="app" value={route} onChange={(e) => setRoute(e.currentTarget.value)} />
              <TextInput label="Profile (optional)" placeholder="default" value={profile} onChange={(e) => setProfile(e.currentTarget.value)} />
            </SimpleGrid>
            <Group justify="flex-end" mt="xs">
              <Button type="submit" loading={loading} leftSection={<IconPlayerPlay size={16} />}>
                Run Explain
              </Button>
            </Group>
          </Stack>
        </form>
      </Card>

      {err && (
        <Alert color="red" title="Explain failed">
          {err}
        </Alert>
      )}

      {result && (
        <Card withBorder padding="md">
          <Group justify="space-between" mb="md" wrap="wrap">
            <Group gap="sm">
              <Badge size="lg" color={actionColor(result.action)}>
                {result.action.toUpperCase()}
              </Badge>
              <Badge size="md" variant="light" color="indigo">
                Score: {result.score}
              </Badge>
              {result.difficulty ? (
                <Badge size="md" variant="outline" color="orange">
                  PoW: {result.difficulty} bits
                </Badge>
              ) : null}
              <Badge size="md" variant="outline" color="gray">
                {result.mode}
              </Badge>
            </Group>
            {result.reason && <Code>{result.reason}</Code>}
          </Group>

          <Title order={5} mb="sm">
            Evaluation Audit Trace
          </Title>
          {!result.audit || result.audit.length === 0 ? (
            <Text size="sm" c="dimmed">
              No rules or providers contributed score deltas (baseline clean allow).
            </Text>
          ) : (
            <Timeline active={result.audit.length} bulletSize={18} lineWidth={2}>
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
                        <Badge size="xs" color={step.delta > 0 ? 'orange' : 'teal'}>
                          {step.delta > 0 ? `+${step.delta}` : step.delta}
                        </Badge>
                      )}
                      {step.action && (
                        <Badge size="xs" color={actionColor(step.action)} variant="outline">
                          {step.action}
                        </Badge>
                      )}
                      {step.tags?.map((t) => (
                        <Badge key={t} size="xs" variant="light">
                          {t}
                        </Badge>
                      ))}
                      {step.error && (
                        <Badge size="xs" color="red" variant="filled">
                          error
                        </Badge>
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
        </Card>
      )}
    </Stack>
  );
}
