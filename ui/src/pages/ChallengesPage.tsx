import { useEffect, useState } from 'react';
import {
  Alert,
  Badge,
  Button,
  Card,
  Divider,
  Group,
  MultiSelect,
  NumberInput,
  Progress,
  SegmentedControl,
  Select,
  SimpleGrid,
  Slider,
  Stack,
  Switch,
  Text,
  TextInput,
  Title,
} from '@mantine/core';
import { IconCheck, IconDeviceFloppy } from '@tabler/icons-react';
import { AegisConfig } from '../api/configTypes';

interface Props {
  cfg: AegisConfig | null;
  canApply: boolean;
  saving: boolean;
  onSave: (next: AegisConfig) => Promise<void>;
  onValidate: (next: AegisConfig) => Promise<void>;
}

export function ChallengesPage({ cfg, canApply, saving, onSave, onValidate }: Props) {
  const [draft, setDraft] = useState<AegisConfig | null>(cfg);

  useEffect(() => {
    if (cfg) setDraft(structuredClone(cfg));
  }, [cfg]);

  if (!draft) {
    return <Text c="dimmed">Loading configuration...</Text>;
  }

  const th = draft.scoring.thresholds;
  const pow = draft.scoring.pow_difficulty;
  const lb = draft.scoring.load_backpressure;
  const ch = draft.challenge;

  const update = (fn: (c: AegisConfig) => void) => {
    const next = structuredClone(draft);
    fn(next);
    setDraft(next);
  };

  return (
    <Stack gap="md">
      <Group justify="space-between" align="center" wrap="wrap">
        <div>
          <Title order={2}>Challenges &amp; Scoring</Title>
          <Text size="sm" c="dimmed">
            Control enforcement mode, risk score thresholds, Proof-of-Work difficulty, and origin load backpressure
          </Text>
        </div>
        <Group gap="xs">
          <Button variant="light" size="sm" loading={saving} leftSection={<IconCheck size={16} />} onClick={() => onValidate(draft)}>
            Validate
          </Button>
          <Button
            size="sm"
            color="teal"
            loading={saving}
            disabled={!canApply}
            leftSection={<IconDeviceFloppy size={16} />}
            onClick={() => onSave(draft)}
          >
            Save &amp; Apply
          </Button>
        </Group>
      </Group>

      {!canApply && (
        <Alert color="yellow" variant="light">
          Live apply is disabled on this node (<Text span ff="monospace">server.admin.writable: false</Text>). You can still dry-run validate changes.
        </Alert>
      )}

      <Card withBorder padding="md">
        <Group justify="space-between" align="center" wrap="wrap">
          <div>
            <Text fw={600}>Global Enforcement Mode</Text>
            <Text size="xs" c="dimmed">
              Shadow mode evaluates all rules, logs decisions, and records metrics without blocking or challenging visitors.
            </Text>
          </div>
          <SegmentedControl
            value={draft.server.enforcement}
            onChange={(v) => update((c) => { c.server.enforcement = v; })}
            data={[
              { label: 'Enforce (Active)', value: 'enforce' },
              { label: 'Shadow (Observe Only)', value: 'shadow' },
            ]}
            color={draft.server.enforcement === 'enforce' ? 'indigo' : 'yellow'}
          />
        </Group>
      </Card>

      <Card withBorder padding="md">
        <Stack gap="md">
          <Group justify="space-between">
            <div>
              <Text fw={600}>Risk Score Action Ladder</Text>
              <Text size="xs" c="dimmed">
                Requests accumulate points from feeds, behavioral buckets, and policy rules.
              </Text>
            </div>
            <Group gap="xs">
              <Badge color="teal" variant="light">0–{th.metarefresh - 1} Allow</Badge>
              {th.metarefresh < th.pow && (
                <Badge color="yellow" variant="light">{th.metarefresh}–{th.pow - 1} MetaRefresh</Badge>
              )}
              {th.pow < th.deny && (
                <Badge color="orange" variant="light">{th.pow}–{th.deny - 1} PoW</Badge>
              )}
              <Badge color="red" variant="light">{th.deny}+ Deny</Badge>
            </Group>
          </Group>

          {(() => {
            const scale = Math.max(100, th.deny + 10);
            const pct = (n: number) => Math.max(0, (n / scale) * 100);
            return (
              <Progress.Root size="lg" radius="sm">
                <Progress.Section value={pct(th.metarefresh)} color="teal" />
                <Progress.Section value={pct(th.pow - th.metarefresh)} color="yellow" />
                <Progress.Section value={pct(th.deny - th.pow)} color="orange" />
                <Progress.Section value={pct(scale - th.deny)} color="red" />
              </Progress.Root>
            );
          })()}

          <SimpleGrid cols={{ base: 1, sm: 3 }} spacing="md">
            <NumberInput
              label="MetaRefresh Threshold"
              description="Fast zero-JS redirect check"
              min={1}
              max={th.pow}
              value={th.metarefresh}
              onChange={(v) => typeof v === 'number' && update((c) => { c.scoring.thresholds.metarefresh = v; })}
            />
            <NumberInput
              label="Proof-of-Work Threshold"
              description="WebWorker SHA-256 challenge"
              min={th.metarefresh}
              max={th.deny}
              value={th.pow}
              onChange={(v) => typeof v === 'number' && update((c) => { c.scoring.thresholds.pow = v; })}
            />
            <NumberInput
              label="Hard Deny Threshold"
              description="Immediate HTTP 403 block"
              min={th.pow}
              max={1000}
              value={th.deny}
              onChange={(v) => typeof v === 'number' && update((c) => { c.scoring.thresholds.deny = v; })}
            />
          </SimpleGrid>
        </Stack>
      </Card>

      <Card withBorder padding="md">
        <Stack gap="md">
          <Text fw={600}>Proof-of-Work &amp; Pass Token Settings</Text>
          <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="lg">
            <div>
              <Group justify="space-between" mb={4}>
                <Text size="sm" fw={500}>Minimum PoW Difficulty</Text>
                <Badge color="orange" variant="light">{pow.min} bits</Badge>
              </Group>
              <Slider
                min={10}
                max={24}
                value={pow.min}
                onChange={(v) => update((c) => {
                  c.scoring.pow_difficulty.min = v;
                  if (c.scoring.pow_difficulty.max < v) c.scoring.pow_difficulty.max = v;
                })}
                marks={[{ value: 12, label: '12 (fast)' }, { value: 18, label: '18' }, { value: 22, label: '22 (hard)' }]}
                mb="md"
              />
            </div>
            <div>
              <Group justify="space-between" mb={4}>
                <Text size="sm" fw={500}>Maximum PoW Difficulty</Text>
                <Badge color="red" variant="light">{pow.max} bits</Badge>
              </Group>
              <Slider
                min={pow.min}
                max={26}
                value={pow.max}
                onChange={(v) => update((c) => { c.scoring.pow_difficulty.max = v; })}
                marks={[{ value: 16, label: '16' }, { value: 20, label: '20' }, { value: 24, label: '24' }]}
                mb="md"
              />
            </div>
          </SimpleGrid>

          <Divider />

          <SimpleGrid cols={{ base: 1, sm: 3 }} spacing="md">
            <Select
              label="Default Challenge Kind"
              data={[
                { value: 'pow-sha256', label: 'SHA-256 Proof-of-Work' },
                { value: 'metarefresh', label: 'MetaRefresh' },
              ]}
              value={ch.default_kind}
              onChange={(v) => v && update((c) => { c.challenge.default_kind = v; })}
            />
            <Select
              label="Non-Browser Action"
              description="For APIs/scripts without Accept: text/html"
              data={[
                { value: 'json_429', label: 'HTTP 429 JSON (Recommended)' },
                { value: 'json_403', label: 'HTTP 403 JSON' },
                { value: 'allow', label: 'Allow Through' },
              ]}
              value={ch.non_browser_action}
              onChange={(v) => v && update((c) => { c.challenge.non_browser_action = v; })}
            />
            <TextInput
              label="Pass Cookie Lifetime (TTL)"
              description="e.g. 6h, 24h"
              value={ch.token.ttl}
              onChange={(e) => {
                const v = e.currentTarget.value;
                update((c) => { c.challenge.token.ttl = v; });
              }}
            />
          </SimpleGrid>

          <MultiSelect
            label="Pass Cookie Binding Fields"
            description="Client properties bound into the HS256 pass cookie to stop cookie sharing across scraper farms"
            data={[
              { value: 'ip_prefix', label: 'IP Prefix (/24 IPv4, /56 IPv6)' },
              { value: 'ua', label: 'User-Agent' },
              { value: 'ja4', label: 'TLS JA4 Fingerprint' },
              { value: 'asn', label: 'ASN' },
            ]}
            value={ch.token.bind_fields ?? []}
            onChange={(v) => update((c) => { c.challenge.token.bind_fields = v; })}
          />
        </Stack>
      </Card>

      <Card withBorder padding="md">
        <Stack gap="md">
          <Group justify="space-between">
            <div>
              <Text fw={600}>Adaptive Origin Latency Backpressure</Text>
              <Text size="xs" c="dimmed">
                Automatically raises challenge scores and PoW difficulty when origin p95 response latency spikes.
              </Text>
            </div>
            <Switch
              checked={lb.enabled}
              onChange={(e) => {
                const checked = e.currentTarget.checked;
                update((c) => { c.scoring.load_backpressure.enabled = checked; });
              }}
              size="md"
              label={lb.enabled ? 'Enabled' : 'Disabled'}
            />
          </Group>
          {lb.enabled && (
            <SimpleGrid cols={{ base: 1, sm: 4 }} spacing="md">
              <NumberInput
                label="p95 Trigger (ms)"
                min={1}
                max={300000}
                value={lb.p95_latency_ms_trigger}
                onChange={(v) => typeof v === 'number' && update((c) => { c.scoring.load_backpressure.p95_latency_ms_trigger = v; })}
              />
              <NumberInput
                label="Max Score Offset"
                min={1}
                max={100}
                value={lb.max_score_offset}
                onChange={(v) => typeof v === 'number' && update((c) => { c.scoring.load_backpressure.max_score_offset = v; })}
              />
              <TextInput
                label="Window"
                value={lb.window}
                onChange={(e) => {
                  const v = e.currentTarget.value;
                  update((c) => { c.scoring.load_backpressure.window = v; });
                }}
              />
              <NumberInput
                label="Min Samples"
                min={1}
                max={512}
                value={lb.min_samples}
                onChange={(v) => typeof v === 'number' && update((c) => { c.scoring.load_backpressure.min_samples = v; })}
              />
            </SimpleGrid>
          )}
        </Stack>
      </Card>
    </Stack>
  );
}
