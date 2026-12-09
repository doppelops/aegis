import { useMemo, useState } from 'react';
import {
  ActionIcon,
  Badge,
  Button,
  Card,
  Code,
  Group,
  Select,
  Stack,
  Table,
  Text,
  TextInput,
  Title,
  Tooltip,
} from '@mantine/core';
import { IconBan, IconPlayerPause, IconPlayerPlay, IconSearch, IconTrash } from '@tabler/icons-react';
import { AegisEvent, actionColor, eventKindColor } from '../api/client';

interface Props {
  events: AegisEvent[];
  paused: boolean;
  onTogglePause: () => void;
  onClear: () => void;
  canWrite: boolean;
  onQuickBan: (ip: string) => void;
}

const EVENT_KIND_OPTIONS = [
  { value: 'all', label: 'All Events' },
  { value: 'request.denied', label: 'request.denied' },
  { value: 'challenge.issued', label: 'challenge.issued' },
  { value: 'challenge.solved', label: 'challenge.solved' },
  { value: 'challenge.failed', label: 'challenge.failed' },
  { value: 'token.replayed', label: 'token.replayed' },
  { value: 'token.binding_mismatch', label: 'token.binding_mismatch' },
  { value: 'request.allowed', label: 'request.allowed' },
];

export function EventsPage({ events, paused, onTogglePause, onClear, canWrite, onQuickBan }: Props) {
  const [kindFilter, setKindFilter] = useState<string>('all');
  const [query, setQuery] = useState('');

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return events.filter((ev) => {
      if (kindFilter !== 'all' && ev.kind !== kindFilter) return false;
      if (!q) return true;
      return (
        (ev.client_ip ?? '').toLowerCase().includes(q) ||
        (ev.route ?? '').toLowerCase().includes(q) ||
        (ev.reason ?? '').toLowerCase().includes(q) ||
        (ev.ja4 ?? '').toLowerCase().includes(q) ||
        (ev.country ?? '').toLowerCase().includes(q)
      );
    });
  }, [events, kindFilter, query]);

  return (
    <Stack gap="md">
      <Group justify="space-between" align="center" wrap="wrap">
        <div>
          <Title order={2}>Live Events</Title>
          <Text size="sm" c="dimmed">
            Server-Sent Events stream from <Code>/api/v1/events</Code> ({filtered.length} shown)
          </Text>
        </div>
        <Group gap="xs">
          <Button
            variant={paused ? 'filled' : 'light'}
            color={paused ? 'teal' : 'yellow'}
            size="xs"
            leftSection={paused ? <IconPlayerPlay size={14} /> : <IconPlayerPause size={14} />}
            onClick={onTogglePause}
          >
            {paused ? 'Resume Stream' : 'Pause Stream'}
          </Button>
          <Button variant="subtle" color="gray" size="xs" leftSection={<IconTrash size={14} />} onClick={onClear}>
            Clear
          </Button>
        </Group>
      </Group>

      <Card withBorder padding="sm">
        <Group gap="sm" grow>
          <TextInput
            placeholder="Filter by IP, route, JA4, country, or reason..."
            leftSection={<IconSearch size={16} />}
            value={query}
            onChange={(e) => setQuery(e.currentTarget.value)}
          />
          <Select
            data={EVENT_KIND_OPTIONS}
            value={kindFilter}
            onChange={(v) => setKindFilter(v ?? 'all')}
            maw={260}
          />
        </Group>
      </Card>

      <Card withBorder padding="md">
        {filtered.length === 0 ? (
          <Text size="sm" c="dimmed">
            No matching events in buffer.
          </Text>
        ) : (
          <Table.ScrollContainer minWidth={820}>
            <Table striped highlightOnHover verticalSpacing="xs">
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Time</Table.Th>
                  <Table.Th>Event</Table.Th>
                  <Table.Th>Client IP</Table.Th>
                  <Table.Th>ASN / Geo</Table.Th>
                  <Table.Th>Route</Table.Th>
                  <Table.Th>Action</Table.Th>
                  <Table.Th>Score</Table.Th>
                  <Table.Th>Reason</Table.Th>
                  <Table.Th w={60}>Ban</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {filtered.slice(0, 200).map((ev, idx) => (
                  <Table.Tr key={ev._seq ?? `${ev.timestamp}-${idx}`}>
                    <Table.Td>
                      <Text size="xs" ff="monospace" c="dimmed">
                        {new Date(ev.timestamp).toLocaleTimeString()}
                      </Text>
                    </Table.Td>
                    <Table.Td>
                      <Badge size="xs" color={eventKindColor(ev.kind)} variant="light">
                        {ev.kind}
                      </Badge>
                    </Table.Td>
                    <Table.Td>
                      <Code>{ev.client_ip || '—'}</Code>
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs" c="dimmed">
                        {ev.asn ? `AS${ev.asn}` : '—'}
                        {ev.country ? ` · ${ev.country}` : ''}
                      </Text>
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs">{ev.route || '—'}</Text>
                    </Table.Td>
                    <Table.Td>
                      {ev.action ? (
                        <Badge size="xs" color={actionColor(ev.action)} variant="outline">
                          {ev.action}
                        </Badge>
                      ) : (
                        '—'
                      )}
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs" fw={600}>
                        {ev.score}
                      </Text>
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs" c="dimmed" truncate="end" maw={220}>
                        {ev.reason || '—'}
                      </Text>
                    </Table.Td>
                    <Table.Td>
                      {ev.client_ip && (
                        <Tooltip label={canWrite ? `Ban ${ev.client_ip} for 1h` : 'Read-only admin mode'}>
                          <ActionIcon
                            size="sm"
                            variant="subtle"
                            color="red"
                            disabled={!canWrite}
                            onClick={() => onQuickBan(ev.client_ip!)}
                            aria-label={`Ban ${ev.client_ip}`}
                          >
                            <IconBan size={15} />
                          </ActionIcon>
                        </Tooltip>
                      )}
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </Table.ScrollContainer>
        )}
      </Card>
    </Stack>
  );
}
