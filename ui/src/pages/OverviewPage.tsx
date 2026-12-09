import { Badge, Button, Card, Code, Group, Progress, SimpleGrid, Stack, Table, Text, Title } from '@mantine/core';
import { IconArrowRight } from '@tabler/icons-react';
import { AegisEvent, Capabilities, NodeStatus, StoredDecision, actionColor, eventKindColor, formatUptime } from '../api/client';

interface Props {
  status: NodeStatus | null;
  caps: Capabilities | null;
  decisions: StoredDecision[];
  events: AegisEvent[];
  onNavigate: (tab: 'events' | 'decisions' | 'explain' | 'config') => void;
}

export function OverviewPage({ status, caps, decisions, events, onNavigate }: Props) {
  let allowed = 0;
  let challenged = 0;
  let denied = 0;
  let replayed = 0;
  for (const ev of events) {
    if (ev.kind === 'request.allowed' || ev.kind === 'challenge.solved') allowed++;
    else if (ev.kind === 'challenge.issued') challenged++;
    else if (ev.kind === 'token.replayed') replayed++;
    else if (ev.kind === 'request.denied' || ev.kind === 'challenge.failed') denied++;
  }
  const total = Math.max(allowed + challenged + denied + replayed, 1);
  const recent = events.slice(0, 12);

  return (
    <Stack gap="md">
      <Group justify="space-between" align="center">
        <div>
          <Title order={2}>Edge Overview</Title>
          <Text size="sm" c="dimmed">
            Real-time control plane snapshot from Aegis Control API {caps?.api_version ?? 'v1'}
          </Text>
        </div>
        <Group gap="xs">
          <Button variant="light" size="xs" rightSection={<IconArrowRight size={14} />} onClick={() => onNavigate('explain')}>
            Test Request
          </Button>
          <Button variant="filled" size="xs" rightSection={<IconArrowRight size={14} />} onClick={() => onNavigate('decisions')}>
            Manage Bans
          </Button>
        </Group>
      </Group>

      <SimpleGrid cols={{ base: 1, xs: 2, md: 4 }} spacing="md">
        <Card withBorder padding="md">
          <Text size="xs" tt="uppercase" fw={700} c="dimmed">
            Node Health
          </Text>
          <Group justify="space-between" mt="xs">
            <Text size="xl" fw={700}>
              {status ? (status.ready ? 'Ready' : 'Draining') : '—'}
            </Text>
            <Badge color={status?.ready ? 'teal' : 'red'} variant="light">
              {status ? formatUptime(status.uptime_seconds) : 'connecting'}
            </Badge>
          </Group>
          <Text size="xs" c="dimmed" mt="xs">
            Mode: {status?.mode ?? '—'} · {status?.routes ?? 0} route(s)
          </Text>
        </Card>

        <Card withBorder padding="md">
          <Text size="xs" tt="uppercase" fw={700} c="dimmed">
            Active Bans
          </Text>
          <Group justify="space-between" mt="xs">
            <Text size="xl" fw={700}>
              {decisions.length}
            </Text>
            <Badge color={caps?.writable ? 'indigo' : 'gray'} variant="light">
              {caps?.writable ? 'Writable' : 'Read-Only'}
            </Badge>
          </Group>
          <Text size="xs" c="dimmed" mt="xs">
            {decisions.filter((d) => !d.automated).length} manual · {decisions.filter((d) => d.automated).length} auto
          </Text>
        </Card>

        <Card withBorder padding="md">
          <Text size="xs" tt="uppercase" fw={700} c="dimmed">
            Challenges &amp; Blocks
          </Text>
          <Group justify="space-between" mt="xs">
            <Text size="xl" fw={700}>
              {challenged + denied + replayed}
            </Text>
            <Badge color={replayed > 0 ? 'red' : 'orange'} variant="light">
              {replayed} replay
            </Badge>
          </Group>
          <Text size="xs" c="dimmed" mt="xs">
            {challenged} challenged · {denied} denied/failed
          </Text>
        </Card>

        <Card withBorder padding="md">
          <Text size="xs" tt="uppercase" fw={700} c="dimmed">
            Live Config Control
          </Text>
          <Group justify="space-between" mt="xs">
            <Text size="xl" fw={700}>
              {status?.enforcement ?? '—'}
            </Text>
            <Badge color={caps?.config_writable ? 'teal' : 'gray'} variant="light">
              {caps?.config_writable ? 'Apply Enabled' : 'Dry-Run Only'}
            </Badge>
          </Group>
          <Text size="xs" c="dimmed" mt="xs">
            Buffer: {events.length} recent events
          </Text>
        </Card>
      </SimpleGrid>

      <Card withBorder padding="md">
        <Group justify="space-between" mb="xs">
          <Text fw={600} size="sm">
            Recent Event Distribution ({events.length} buffered)
          </Text>
          <Group gap="xs">
            <Badge size="xs" color="teal" variant="light">
              Allowed/Solved: {allowed}
            </Badge>
            <Badge size="xs" color="orange" variant="light">
              Challenged: {challenged}
            </Badge>
            <Badge size="xs" color="red" variant="light">
              Denied/Failed: {denied + replayed}
            </Badge>
          </Group>
        </Group>
        <Progress.Root size="xl" radius="sm">
          <Progress.Section value={(allowed / total) * 100} color="teal" />
          <Progress.Section value={(challenged / total) * 100} color="orange" />
          <Progress.Section value={((denied + replayed) / total) * 100} color="red" />
        </Progress.Root>
      </Card>

      <Card withBorder padding="md">
        <Group justify="space-between" mb="sm">
          <Title order={4}>Latest Edge Activity</Title>
          <Button variant="subtle" size="xs" rightSection={<IconArrowRight size={14} />} onClick={() => onNavigate('events')}>
            Open Live Stream
          </Button>
        </Group>
        {recent.length === 0 ? (
          <Text size="sm" c="dimmed">
            No events recorded yet. Send traffic through Aegis to observe live decisions.
          </Text>
        ) : (
          <Table.ScrollContainer minWidth={640}>
            <Table striped highlightOnHover verticalSpacing="xs">
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Time</Table.Th>
                  <Table.Th>Event</Table.Th>
                  <Table.Th>Client IP</Table.Th>
                  <Table.Th>Route</Table.Th>
                  <Table.Th>Action</Table.Th>
                  <Table.Th>Score</Table.Th>
                  <Table.Th>Reason</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {recent.map((ev, idx) => (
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
