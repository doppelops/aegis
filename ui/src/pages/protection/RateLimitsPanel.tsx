import { useState } from 'react';
import {
  ActionIcon,
  Badge,
  Button,
  Card,
  Code,
  Divider,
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
  Tooltip,
} from '@mantine/core';
import { useDisclosure } from '@mantine/hooks';
import { IconEdit, IconPlus, IconTrash } from '@tabler/icons-react';
import { AegisConfig, BucketConfig } from '../../api/configTypes';
import { FieldLabel } from '../../components/FieldLabel';

interface Props {
  draft: AegisConfig;
  onChange: (updater: (c: AegisConfig) => void) => void;
}

export function RateLimitsPanel({ draft, onChange }: Props) {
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
  const [bMethods, setBMethods] = useState('');
  const [bTools, setBTools] = useState('');

  const bh = draft.behavior;
  const buckets = bh.buckets ?? [];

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
    setBMethods('');
    setBTools('');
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
    setBMethods((b.match_mcp_methods ?? []).join(', '));
    setBTools((b.match_mcp_tools ?? []).join(', '));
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
        setBStatusError('Enter at least one HTTP status code between 100 and 599.');
        return;
      }
      setBStatusError(null);
      b.match_status = codes;
    } else {
      const list = (v: string) => v.split(',').map((x) => x.trim()).filter(Boolean);
      if (list(bMethods).length) b.match_mcp_methods = list(bMethods);
      if (list(bTools).length) b.match_mcp_tools = list(bTools);
    }
    onChange((c) => {
      if (!c.behavior.buckets) c.behavior.buckets = [];
      if (editIdx === null) c.behavior.buckets.push(b);
      else c.behavior.buckets[editIdx] = b;
    });
    close();
  };

  return (
    <Stack gap="md">
      <Card withBorder padding="md">
        <Stack gap="md">
          <Group justify="space-between" align="center" wrap="wrap" gap="sm">
            <div>
              <Text fw={600}>Rate &amp; anomaly engine</Text>
              <Text size="xs" c="dimmed">
                Tracks request bursts, 404 storms, challenge failures, and cookie reuse per IP, subnet, ASN, or JA4.
              </Text>
            </div>
            <Switch
              size="md"
              checked={bh.enabled}
              onChange={(e) => {
                const checked = e.currentTarget.checked;
                onChange((c) => {
                  c.behavior.enabled = checked;
                });
              }}
              label={bh.enabled ? 'Enabled' : 'Disabled'}
            />
          </Group>
          <SimpleGrid cols={{ base: 1, sm: 3 }} spacing="md">
            <NumberInput
              label={<FieldLabel label="Max tracked entries" tip="Upper cap on active counters kept in memory." />}
              min={1024}
              max={5000000}
              value={bh.max_entries}
              onChange={(v) =>
                typeof v === 'number' &&
                onChange((c) => {
                  c.behavior.max_entries = v;
                })
              }
            />
            <NumberInput
              label={
                <FieldLabel
                  label="Replay threshold"
                  tip="How many distinct client bindings sharing one pass cookie trigger a token.replayed event."
                />
              }
              min={2}
              max={16}
              value={bh.replay_threshold}
              onChange={(v) =>
                typeof v === 'number' &&
                onChange((c) => {
                  c.behavior.replay_threshold = v;
                })
              }
            />
            <TextInput
              label={<FieldLabel label="Replay window" tip="Time window for counting distinct bindings on the same pass cookie." />}
              placeholder="10m"
              value={bh.replay_window}
              onChange={(e) => {
                const v = e.currentTarget.value;
                onChange((c) => {
                  c.behavior.replay_window = v;
                });
              }}
            />
          </SimpleGrid>
        </Stack>
      </Card>

      <Card withBorder padding="md">
        <Group justify="space-between" align="flex-start" mb="sm" wrap="wrap">
          <div>
            <Text fw={600}>Buckets</Text>
            <Text size="xs" c="dimmed">
              Each bucket adds score points when a client exceeds its limit within the window.
            </Text>
          </div>
          <Button size="xs" leftSection={<IconPlus size={14} />} onClick={openAdd}>
            Add bucket
          </Button>
        </Group>
        {buckets.length === 0 ? (
          <Text size="sm" c="dimmed">
            No rate-limit buckets configured.
          </Text>
        ) : (
          <Table.ScrollContainer minWidth={720}>
            <Table striped highlightOnHover verticalSpacing="xs">
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Name</Table.Th>
                  <Table.Th>Scope</Table.Th>
                  <Table.Th>Counts</Table.Th>
                  <Table.Th>Limit</Table.Th>
                  <Table.Th>Score</Table.Th>
                  <Table.Th>Options</Table.Th>
                  <Table.Th w={90}>Actions</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {buckets.map((b, idx) => (
                  <Table.Tr key={`${b.name}-${idx}`}>
                    <Table.Td>
                      <Code>{b.name}</Code>
                    </Table.Td>
                    <Table.Td>
                      <Badge size="xs" variant="light">
                        {b.scope}
                      </Badge>
                    </Table.Td>
                    <Table.Td>
                      {b.event ? (
                        <Badge size="xs" color="orange" variant="outline">
                          {b.event}
                        </Badge>
                      ) : b.match_status && b.match_status.length > 0 ? (
                        <Badge size="xs" color="yellow" variant="outline">
                          HTTP {b.match_status.join(', ')}
                        </Badge>
                      ) : (
                        <Badge size="xs" color="blue" variant="outline">
                          request rate
                        </Badge>
                      )}
                      {!b.event && !(b.match_status && b.match_status.length > 0) && ((b.match_mcp_methods?.length ?? 0) + (b.match_mcp_tools?.length ?? 0) > 0) && (
                        <Text size="xs" c="dimmed">
                          {[...(b.match_mcp_methods ?? []), ...(b.match_mcp_tools ?? [])].join(', ')}
                        </Text>
                      )}
                    </Table.Td>
                    <Table.Td>
                      <Code>
                        {b.limit} / {b.window}
                      </Code>
                    </Table.Td>
                    <Table.Td>
                      <Badge size="xs" color="red" variant="light">
                        +{b.score_delta}
                      </Badge>
                    </Table.Td>
                    <Table.Td>
                      <Group gap={4}>
                        {b.bypass_pass && (
                          <Badge size="xs" color="indigo" variant="light">
                            bypass pass
                          </Badge>
                        )}
                        {b.ban_ttl && b.ban_ttl !== '0s' && (
                          <Badge size="xs" color="red" variant="filled">
                            auto-ban {b.ban_ttl}
                          </Badge>
                        )}
                      </Group>
                    </Table.Td>
                    <Table.Td>
                      <Group gap={2} wrap="nowrap">
                        <Tooltip label="Edit bucket" withArrow>
                          <ActionIcon aria-label="Edit bucket" size="sm" variant="subtle" onClick={() => openEdit(idx)}>
                            <IconEdit size={14} />
                          </ActionIcon>
                        </Tooltip>
                        <Tooltip label="Delete bucket" withArrow>
                          <ActionIcon
                            aria-label="Delete bucket"
                            size="sm"
                            variant="subtle"
                            color="red"
                            onClick={() =>
                              onChange((c) => {
                                c.behavior.buckets.splice(idx, 1);
                              })
                            }
                          >
                            <IconTrash size={14} />
                          </ActionIcon>
                        </Tooltip>
                      </Group>
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </Table.ScrollContainer>
        )}
      </Card>

      <Modal opened={modalOpen} onClose={close} title={editIdx === null ? 'Add bucket' : 'Edit bucket'} size="md">
        <form onSubmit={saveBucket}>
          <Stack gap="sm">
            <SimpleGrid cols={2}>
              <TextInput
                label={<FieldLabel label="Name" tip="Identifier shown in logs and explain traces." />}
                value={bName}
                onChange={(e) => setBName(e.currentTarget.value)}
                required
              />
              <Select
                label={<FieldLabel label="Scope" tip="Key used to group requests into the same counter." />}
                data={[
                  'ip',
                  'prefix',
                  'asn',
                  'ja4',
                  'ip+ja4',
                  { value: 'mcp_session', label: 'mcp_session (MCP session id)' },
                ]}
                value={bScope}
                allowDeselect={false}
                onChange={(v) => {
                  if (!v) return;
                  setBScope(v);
                  if (v === 'mcp_session') setBTrigger('rate'); // an MCP session can only count requests
                }}
              />
            </SimpleGrid>
            <Select
              label={<FieldLabel label="Trigger" tip="What increments this bucket." />}
              data={[
                { value: 'rate', label: 'All requests (burst)' },
                { value: 'status', label: 'Origin HTTP status (404 / 401 storms)' },
                { value: 'event', label: 'Challenge or token event' },
              ]}
              value={bTrigger}
              allowDeselect={false}
              disabled={bScope === 'mcp_session'}
              onChange={(v) => v && setBTrigger(v)}
            />
            {bTrigger === 'rate' && (
              <SimpleGrid cols={2}>
                <TextInput
                  label={<FieldLabel label="Only these MCP methods" tip="Optional, comma-separated, for MCP, A2A, or agent sites. For example tools/call. Blank counts every request." />}
                  placeholder="tools/call"
                  value={bMethods}
                  onChange={(e) => setBMethods(e.currentTarget.value)}
                />
                <TextInput
                  label={<FieldLabel label="Only these tools" tip="Optional, comma-separated tool or prompt names of tools/call and prompts/get requests." />}
                  placeholder="search_deals"
                  value={bTools}
                  onChange={(e) => setBTools(e.currentTarget.value)}
                />
              </SimpleGrid>
            )}
            {bTrigger === 'status' && (
              <TextInput
                label={<FieldLabel label="Status codes" tip="Comma-separated HTTP status codes from the origin." />}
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
                label={<FieldLabel label="Event" tip="Aegis challenge or cookie event to count." />}
                data={['challenge.failed', 'challenge.abandoned', 'token.replayed']}
                value={bEvent}
                allowDeselect={false}
                onChange={(v) => v && setBEvent(v)}
              />
            )}

            <Divider label="Threshold & action" labelPosition="left" mt="xs" />

            <SimpleGrid cols={3}>
              <NumberInput
                label={<FieldLabel label="Limit" tip="Count allowed per window before tripping." />}
                min={0}
                max={1000000}
                value={bLimit}
                onChange={(v) => typeof v === 'number' && setBLimit(v)}
              />
              <TextInput
                label={<FieldLabel label="Window" tip="Duration such as 10s, 1m, or 15m." />}
                placeholder="1m"
                value={bWindow}
                onChange={(e) => setBWindow(e.currentTarget.value)}
                required
              />
              <NumberInput
                label={<FieldLabel label="Score delta" tip="Points added while the bucket is over limit." />}
                min={1}
                max={200}
                value={bDelta}
                onChange={(v) => typeof v === 'number' && setBDelta(v)}
              />
            </SimpleGrid>
            <Switch
              label={
                <FieldLabel
                  label="Ignore valid pass cookies"
                  tip="Runs this bucket even when a visitor holds a valid pass cookie, stopping solve-once scrapers."
                />
              }
              checked={bBypass}
              onChange={(e) => setBBypass(e.currentTarget.checked)}
            />
            {bTrigger === 'event' && bScope === 'ip' && (bEvent === 'challenge.failed' || bEvent === 'token.replayed') && (
              <TextInput
                label={
                  <FieldLabel
                    label="Auto-ban TTL"
                    tip="Optional duration (such as 15m or 1h) to store an automatic IP ban when tripped."
                  />
                }
                placeholder="15m"
                value={bBanTTL}
                onChange={(e) => setBBanTTL(e.currentTarget.value)}
              />
            )}
            <Group justify="flex-end" mt="sm">
              <Button variant="default" onClick={close}>
                Cancel
              </Button>
              <Button type="submit">Save bucket</Button>
            </Group>
          </Stack>
        </form>
      </Modal>
    </Stack>
  );
}
