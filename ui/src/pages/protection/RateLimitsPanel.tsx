import { useState } from 'react';
import {
  ActionIcon,
  Badge,
  Button,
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
import { EmptyState, SectionCard, StatusBadge } from '../../components/ui';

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
    setBName(`limit_${buckets.length + 1}`);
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
    <div className="aegis-page">
      <SectionCard
        title="Rate limits & anomaly detection"
        description="Counts request bursts, 404 storms, failed challenges, and shared pass cookies per IP, subnet, network (ASN), or TLS fingerprint."
        rightSection={
          <Switch
            checked={bh.enabled}
            onChange={(e) => {
              const checked = e.currentTarget.checked;
              onChange((c) => {
                c.behavior.enabled = checked;
              });
            }}
            label={bh.enabled ? 'On' : 'Off'}
          />
        }
      >
        <SimpleGrid cols={{ base: 1, sm: 3 }} spacing="md">
          <NumberInput
            label={<FieldLabel label="Max tracked entries" tip="Maximum active counters kept in memory." />}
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
                label="Cookie reuse threshold"
                tip="How many different visitors sharing one pass cookie triggers a token.replayed alert."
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
            label={<FieldLabel label="Cookie reuse window" tip="Time window for detecting one pass cookie shared across clients." />}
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
      </SectionCard>

      <SectionCard
        title="Rate-limit rules"
        description="Adds score points (and optional auto-bans) when a visitor crosses a limit within its time window."
        rightSection={
          <Button size="xs" leftSection={<IconPlus size={14} />} onClick={openAdd}>
            Add rate limit
          </Button>
        }
        flush
      >
        {buckets.length === 0 ? (
          <EmptyState title="No rate-limit rules configured" description="Add a rule to catch request bursts, 404 storms, or repeated failed checks." />
        ) : (
          <div className="aegis-table-wrap">
            <Table highlightOnHover>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Name</Table.Th>
                  <Table.Th>Group by</Table.Th>
                  <Table.Th>Counts</Table.Th>
                  <Table.Th>Limit</Table.Th>
                  <Table.Th>Score added</Table.Th>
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
                      <Badge size="xs" variant="default">
                        {b.scope}
                      </Badge>
                    </Table.Td>
                    <Table.Td>
                      {b.event ? (
                        <Badge size="xs" variant="default">
                          {b.event}
                        </Badge>
                      ) : b.match_status && b.match_status.length > 0 ? (
                        <Badge size="xs" variant="default">
                          HTTP {b.match_status.join(', ')}
                        </Badge>
                      ) : (
                        <Badge size="xs" variant="default">
                          All requests
                        </Badge>
                      )}
                      {!b.event &&
                        !(b.match_status && b.match_status.length > 0) &&
                        (b.match_mcp_methods?.length ?? 0) + (b.match_mcp_tools?.length ?? 0) > 0 && (
                          <Text size="xs" c="dimmed" mt={2}>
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
                      <Badge size="xs" variant="default">
                        +{b.score_delta}
                      </Badge>
                    </Table.Td>
                    <Table.Td>
                      <Group gap={4}>
                        {b.bypass_pass && (
                          <Badge size="xs" variant="default">
                            Ignores pass cookie
                          </Badge>
                        )}
                        {b.ban_ttl && b.ban_ttl !== '0s' && (
                          <StatusBadge size="xs" tone="block">
                            Auto-ban {b.ban_ttl}
                          </StatusBadge>
                        )}
                      </Group>
                    </Table.Td>
                    <Table.Td>
                      <Group gap={2} wrap="nowrap">
                        <Tooltip label="Edit rate limit" withArrow>
                          <ActionIcon aria-label="Edit bucket" size="sm" variant="subtle" onClick={() => openEdit(idx)}>
                            <IconEdit size={14} />
                          </ActionIcon>
                        </Tooltip>
                        <Tooltip label="Delete rate limit" withArrow>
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
          </div>
        )}
      </SectionCard>

      <Modal opened={modalOpen} onClose={close} title={editIdx === null ? 'Add rate limit' : 'Edit rate limit'} size="md">
        <form onSubmit={saveBucket}>
          <Stack gap="sm">
            <SimpleGrid cols={2}>
              <TextInput
                label={<FieldLabel label="Name" tip="Identifier shown in logs and test-request traces." />}
                value={bName}
                onChange={(e) => setBName(e.currentTarget.value)}
                required
              />
              <Select
                label={<FieldLabel label="Group by" tip="How requests are grouped into the same counter." />}
                data={[
                  { value: 'ip', label: 'IP address' },
                  { value: 'prefix', label: 'Subnet (/24 or /56)' },
                  { value: 'asn', label: 'Network (ASN)' },
                  { value: 'ja4', label: 'TLS fingerprint (JA4)' },
                  { value: 'ip+ja4', label: 'IP + TLS fingerprint' },
                  { value: 'mcp_session', label: 'MCP session ID' },
                ]}
                value={bScope}
                allowDeselect={false}
                onChange={(v) => {
                  if (!v) return;
                  setBScope(v);
                  if (v === 'mcp_session') setBTrigger('rate');
                }}
              />
            </SimpleGrid>
            <Select
              label={<FieldLabel label="What to count" tip="Which traffic increments this counter." />}
              data={[
                { value: 'rate', label: 'All requests (burst)' },
                { value: 'status', label: 'Origin HTTP status codes (such as 404 or 401)' },
                { value: 'event', label: 'Challenge failure or cookie replay event' },
              ]}
              value={bTrigger}
              allowDeselect={false}
              disabled={bScope === 'mcp_session'}
              onChange={(v) => v && setBTrigger(v)}
            />
            {bTrigger === 'rate' && (
              <SimpleGrid cols={2}>
                <TextInput
                  label={<FieldLabel label="Only these MCP methods" tip="Optional comma-separated list (for example tools/call). Blank counts every request." />}
                  placeholder="tools/call"
                  value={bMethods}
                  onChange={(e) => setBMethods(e.currentTarget.value)}
                />
                <TextInput
                  label={<FieldLabel label="Only these tools" tip="Optional comma-separated tool or prompt names." />}
                  placeholder="search_deals"
                  value={bTools}
                  onChange={(e) => setBTools(e.currentTarget.value)}
                />
              </SimpleGrid>
            )}
            {bTrigger === 'status' && (
              <TextInput
                label={<FieldLabel label="Status codes" tip="Comma-separated HTTP status codes from your origin." />}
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
                label={<FieldLabel label="Event" tip="Challenge or pass-cookie event to count." />}
                data={['challenge.failed', 'challenge.abandoned', 'token.replayed']}
                value={bEvent}
                allowDeselect={false}
                onChange={(v) => v && setBEvent(v)}
              />
            )}

            <Divider label="Limit & action" labelPosition="left" mt="xs" />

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
                label={<FieldLabel label="Score added" tip="Points added while the client stays over the limit." />}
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
                  tip="Still enforce this limit after a visitor solves a challenge, stopping solve-once scrapers."
                />
              }
              checked={bBypass}
              onChange={(e) => setBBypass(e.currentTarget.checked)}
            />
            {bTrigger === 'event' && bScope === 'ip' && (bEvent === 'challenge.failed' || bEvent === 'token.replayed') && (
              <TextInput
                label={<FieldLabel label="Auto-ban duration" tip="Optional duration (such as 15m or 1h) to ban the IP automatically when tripped." />}
                placeholder="15m"
                value={bBanTTL}
                onChange={(e) => setBBanTTL(e.currentTarget.value)}
              />
            )}
            <Group justify="flex-end" mt="sm">
              <Button variant="default" onClick={close}>
                Cancel
              </Button>
              <Button type="submit">Save rate limit</Button>
            </Group>
          </Stack>
        </form>
      </Modal>
    </div>
  );
}
