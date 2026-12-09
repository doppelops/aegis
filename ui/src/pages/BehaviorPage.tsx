import { useEffect, useState } from 'react';
import {
  ActionIcon,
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
  TextInput,
  Title,
} from '@mantine/core';
import { useDisclosure } from '@mantine/hooks';
import { IconCheck, IconDeviceFloppy, IconEdit, IconPlus, IconTrash } from '@tabler/icons-react';
import { AegisConfig, BucketConfig } from '../api/configTypes';

interface Props {
  cfg: AegisConfig | null;
  canApply: boolean;
  saving: boolean;
  onSave: (next: AegisConfig) => Promise<void>;
  onValidate: (next: AegisConfig) => Promise<void>;
}

export function BehaviorPage({ cfg, canApply, saving, onSave, onValidate }: Props) {
  const [draft, setDraft] = useState<AegisConfig | null>(cfg);
  const [modalOpen, { open, close }] = useDisclosure(false);
  const [editIdx, setEditIdx] = useState<number | null>(null);

  const [bName, setBName] = useState('');
  const [bScope, setBScope] = useState('ip');
  const [bTrigger, setBTrigger] = useState('rate');
  const [bStatuses, setBStatuses] = useState('404');
  const [bStatusError, setBStatusError] = useState<string | null>(null);
  const [bEvent, setBEvent] = useState('challenge.failed');
  const [bLimit, setBLimit] = useState<number>(30);
  const [bWindow, setBWindow] = useState('1m');
  const [bDelta, setBDelta] = useState<number>(55);
  const [bBypass, setBBypass] = useState(false);
  const [bBanTTL, setBBanTTL] = useState('');

  useEffect(() => {
    if (cfg) setDraft(structuredClone(cfg));
  }, [cfg]);

  if (!draft) return <Text c="dimmed">Loading behavioral settings...</Text>;

  const bh = draft.behavior;
  const buckets = bh.buckets ?? [];

  const update = (fn: (c: AegisConfig) => void) => {
    const next = structuredClone(draft);
    fn(next);
    setDraft(next);
  };

  const openAdd = () => {
    setEditIdx(null);
    setBName(`bucket_${buckets.length + 1}`);
    setBScope('ip');
    setBTrigger('rate');
    setBStatuses('404');
    setBStatusError(null);
    setBEvent('challenge.failed');
    setBLimit(30);
    setBWindow('1m');
    setBDelta(55);
    setBBypass(true);
    setBBanTTL('');
    open();
  };

  const openEdit = (idx: number) => {
    const b = buckets[idx];
    setEditIdx(idx);
    setBName(b.name);
    setBScope(b.scope);
    if (b.event) {
      setBTrigger('event');
      setBEvent(b.event);
    } else if (b.match_status && b.match_status.length > 0) {
      setBTrigger('status');
      setBStatuses(b.match_status.join(', '));
    } else {
      setBTrigger('rate');
    }
    setBLimit(b.limit);
    setBStatusError(null);
    setBWindow(b.window);
    setBDelta(b.score_delta);
    setBBypass(Boolean(b.bypass_pass));
    setBBanTTL(b.ban_ttl && b.ban_ttl !== '0s' ? b.ban_ttl : '');
    open();
  };

  const saveBucket = (e: React.FormEvent) => {
    e.preventDefault();
    const b: BucketConfig = {
      name: bName.trim(),
      scope: bScope,
      window: bWindow.trim(),
      limit: bLimit,
      score_delta: bDelta,
      bypass_pass: bBypass,
    };
    if (bTrigger === 'event') {
      b.event = bEvent;
      if (bScope === 'ip' && bBanTTL.trim() && (bEvent === 'challenge.failed' || bEvent === 'token.replayed')) {
        b.ban_ttl = bBanTTL.trim();
      }
    } else if (bTrigger === 'status') {
      const codes = bStatuses
        .split(',')
        .map((s) => parseInt(s.trim(), 10))
        .filter((n) => !Number.isNaN(n) && n >= 100 && n < 600);
      if (codes.length === 0) {
        setBStatusError('Enter at least one valid HTTP status code (100–599)');
        return;
      }
      setBStatusError(null);
      b.match_status = codes;
    }
    update((c) => {
      if (!c.behavior.buckets) c.behavior.buckets = [];
      if (editIdx === null) c.behavior.buckets.push(b);
      else c.behavior.buckets[editIdx] = b;
    });
    close();
  };

  return (
    <Stack gap="md">
      <Group justify="space-between" align="center" wrap="wrap">
        <div>
          <Title order={2}>Behavioral Defenses</Title>
          <Text size="sm" c="dimmed">
            Sharded GCRA leaky buckets catching bursts, 404 storms, challenge abuse, and pass-cookie replay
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
        <Stack gap="md">
          <Group justify="space-between">
            <div>
              <Text fw={600}>Behavioral Engine</Text>
              <Text size="xs" c="dimmed">Track per-IP/prefix/ASN/JA4 traffic anomalies inline with bounded memory.</Text>
            </div>
            <Switch
              size="md"
              checked={bh.enabled}
              onChange={(e) => {
                const checked = e.currentTarget.checked;
                update((c) => { c.behavior.enabled = checked; });
              }}
              label={bh.enabled ? 'Enabled' : 'Disabled'}
            />
          </Group>
          <SimpleGrid cols={{ base: 1, sm: 3 }} spacing="md">
            <NumberInput
              label="Max Tracked Entries"
              min={1024}
              max={5000000}
              value={bh.max_entries}
              onChange={(v) => typeof v === 'number' && update((c) => { c.behavior.max_entries = v; })}
            />
            <NumberInput
              label="Cookie Replay Threshold"
              description="Distinct bindings per pass-cookie jti"
              min={2}
              max={16}
              value={bh.replay_threshold}
              onChange={(v) => typeof v === 'number' && update((c) => { c.behavior.replay_threshold = v; })}
            />
            <TextInput
              label="Cookie Replay Window"
              value={bh.replay_window}
              onChange={(e) => {
                const v = e.currentTarget.value;
                update((c) => { c.behavior.replay_window = v; });
              }}
            />
          </SimpleGrid>
        </Stack>
      </Card>

      <Card withBorder padding="md">
        <Group justify="space-between" mb="sm">
          <Text fw={600}>Leaky Buckets</Text>
          <Button size="xs" leftSection={<IconPlus size={14} />} onClick={openAdd}>
            Add Bucket
          </Button>
        </Group>
        {buckets.length === 0 ? (
          <Text size="sm" c="dimmed">No behavioral buckets configured.</Text>
        ) : (
          <Table.ScrollContainer minWidth={720}>
            <Table striped highlightOnHover verticalSpacing="xs">
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Name</Table.Th>
                  <Table.Th>Scope</Table.Th>
                  <Table.Th>Trigger</Table.Th>
                  <Table.Th>Limit / Window</Table.Th>
                  <Table.Th>Score</Table.Th>
                  <Table.Th>Options</Table.Th>
                  <Table.Th w={90}>Actions</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {buckets.map((b, idx) => (
                  <Table.Tr key={`${b.name}-${idx}`}>
                    <Table.Td><Code>{b.name}</Code></Table.Td>
                    <Table.Td><Badge size="xs" variant="light">{b.scope}</Badge></Table.Td>
                    <Table.Td>
                      {b.event ? (
                        <Badge size="xs" color="orange" variant="outline">{b.event}</Badge>
                      ) : b.match_status && b.match_status.length > 0 ? (
                        <Badge size="xs" color="yellow" variant="outline">HTTP {b.match_status.join(',')}</Badge>
                      ) : (
                        <Badge size="xs" color="blue" variant="outline">request rate</Badge>
                      )}
                    </Table.Td>
                    <Table.Td><Code>{b.limit} / {b.window}</Code></Table.Td>
                    <Table.Td><Badge size="xs" color="red" variant="light">+{b.score_delta}</Badge></Table.Td>
                    <Table.Td>
                      <Group gap={4}>
                        {b.bypass_pass && <Badge size="xs" color="indigo" variant="light">bypass_pass</Badge>}
                        {b.ban_ttl && b.ban_ttl !== '0s' && <Badge size="xs" color="red" variant="filled">auto-ban {b.ban_ttl}</Badge>}
                      </Group>
                    </Table.Td>
                    <Table.Td>
                      <Group gap={4}>
                        <ActionIcon size="sm" variant="subtle" onClick={() => openEdit(idx)}><IconEdit size={14} /></ActionIcon>
                        <ActionIcon size="sm" variant="subtle" color="red" onClick={() => update((c) => { c.behavior.buckets.splice(idx, 1); })}>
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

      <Modal opened={modalOpen} onClose={close} title={editIdx === null ? 'Add Behavioral Bucket' : 'Edit Behavioral Bucket'} size="md">
        <form onSubmit={saveBucket}>
          <Stack gap="sm">
            <SimpleGrid cols={2}>
              <TextInput label="Bucket Name" value={bName} onChange={(e) => setBName(e.currentTarget.value)} required />
              <Select label="Scope" data={['ip', 'prefix', 'asn', 'ja4', 'ip+ja4']} value={bScope} onChange={(v) => v && setBScope(v)} />
            </SimpleGrid>
            <Select
              label="What to Count"
              data={[
                { value: 'rate', label: 'All Requests (Burst Detection)' },
                { value: 'status', label: 'Origin HTTP Statuses (404 / 401 Storms)' },
                { value: 'event', label: 'Challenge / Token Event' },
              ]}
              value={bTrigger}
              onChange={(v) => v && setBTrigger(v)}
            />
            {bTrigger === 'status' && (
              <TextInput
                label="HTTP Status Codes (comma-separated)"
                value={bStatuses}
                error={bStatusError}
                onChange={(e) => {
                  setBStatuses(e.currentTarget.value);
                  setBStatusError(null);
                }}
                required
              />
            )}
            {bTrigger === 'event' && (
              <Select
                label="Event Kind"
                data={['challenge.failed', 'challenge.abandoned', 'token.replayed']}
                value={bEvent}
                onChange={(v) => v && setBEvent(v)}
              />
            )}
            <SimpleGrid cols={3}>
              <NumberInput label="Limit" min={0} max={1000000} value={bLimit} onChange={(v) => typeof v === 'number' && setBLimit(v)} />
              <TextInput label="Window" placeholder="1m" value={bWindow} onChange={(e) => setBWindow(e.currentTarget.value)} required />
              <NumberInput label="Score Delta" min={1} max={200} value={bDelta} onChange={(v) => typeof v === 'number' && setBDelta(v)} />
            </SimpleGrid>
            <Switch
              label="Bypass valid pass cookies when tripped (stops solve-once, scrape-fast)"
              checked={bBypass}
              onChange={(e) => setBBypass(e.currentTarget.checked)}
            />
            {bTrigger === 'event' && bScope === 'ip' && (bEvent === 'challenge.failed' || bEvent === 'token.replayed') && (
              <TextInput
                label="Auto-Ban TTL (optional)"
                description="Persists an automated ban to StateStore (e.g. 5m, 1h)"
                placeholder="15m"
                value={bBanTTL}
                onChange={(e) => setBBanTTL(e.currentTarget.value)}
              />
            )}
            <Group justify="flex-end" mt="sm">
              <Button variant="default" onClick={close}>Cancel</Button>
              <Button type="submit">Save Bucket</Button>
            </Group>
          </Stack>
        </form>
      </Modal>
    </Stack>
  );
}
