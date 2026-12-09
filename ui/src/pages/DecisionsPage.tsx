import { useState } from 'react';
import {
  ActionIcon,
  Alert,
  Badge,
  Button,
  Card,
  Code,
  Group,
  Modal,
  Select,
  Stack,
  Table,
  Text,
  TextInput,
  Title,
  Tooltip,
} from '@mantine/core';
import { useDisclosure } from '@mantine/hooks';
import { notifications } from '@mantine/notifications';
import { IconPlus, IconRefresh, IconTrash } from '@tabler/icons-react';
import { api, StoredDecision } from '../api/client';

interface Props {
  decisions: StoredDecision[];
  writable: boolean;
  scopes: string[];
  onRefresh: () => void;
}

export function DecisionsPage({ decisions, writable, scopes, onRefresh }: Props) {
  const [modalOpen, { open, close }] = useDisclosure(false);
  const [scope, setScope] = useState<string>(scopes[0] || 'ip');
  const [key, setKey] = useState('');
  const [ttl, setTtl] = useState('1h');
  const [reason, setReason] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    try {
      await api.addDecision({
        scope,
        key: key.trim(),
        action: 'deny',
        ttl: ttl.trim() || undefined,
        reason: reason.trim() || undefined,
      });
      notifications.show({ color: 'teal', title: 'Ban Created', message: `${scope}:${key.trim()} denied` });
      setKey('');
      setReason('');
      close();
      onRefresh();
    } catch (err) {
      notifications.show({ color: 'red', title: 'Create failed', message: err instanceof Error ? err.message : String(err) });
    } finally {
      setSubmitting(false);
    }
  };

  const handleDelete = async (d: StoredDecision) => {
    try {
      await api.deleteDecision(d.scope, d.key);
      notifications.show({ color: 'teal', title: 'Decision Removed', message: `Unbanned ${d.scope}:${d.key}` });
      onRefresh();
    } catch (err) {
      notifications.show({ color: 'red', title: 'Delete failed', message: err instanceof Error ? err.message : String(err) });
    }
  };

  return (
    <Stack gap="md">
      <Group justify="space-between" align="center">
        <div>
          <Title order={2}>Active Decisions</Title>
          <Text size="sm" c="dimmed">
            Manual operator bans and automated behavioral bans stored in <Code>StateStore</Code>
          </Text>
        </div>
        <Group gap="xs">
          <Button variant="default" size="xs" leftSection={<IconRefresh size={14} />} onClick={onRefresh}>
            Refresh
          </Button>
          <Button size="xs" color="red" leftSection={<IconPlus size={14} />} disabled={!writable} onClick={open}>
            Add Ban
          </Button>
        </Group>
      </Group>

      {!writable && (
        <Alert color="yellow" variant="light" title="Read-only mode">
          <Code>server.admin.writable</Code> is disabled on this Aegis node. Decisions can be viewed but not modified.
        </Alert>
      )}

      <Card withBorder padding="md">
        {decisions.length === 0 ? (
          <Text size="sm" c="dimmed">
            No active bans in StateStore.
          </Text>
        ) : (
          <Table.ScrollContainer minWidth={720}>
            <Table striped highlightOnHover verticalSpacing="xs">
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Scope</Table.Th>
                  <Table.Th>Key</Table.Th>
                  <Table.Th>Source</Table.Th>
                  <Table.Th>Reason</Table.Th>
                  <Table.Th>Created</Table.Th>
                  <Table.Th>Expires</Table.Th>
                  <Table.Th w={70}>Remove</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {decisions.map((d) => (
                  <Table.Tr key={`${d.scope}:${d.key}`}>
                    <Table.Td>
                      <Badge size="xs" variant="light" color="indigo">
                        {d.scope}
                      </Badge>
                    </Table.Td>
                    <Table.Td>
                      <Code>{d.key}</Code>
                    </Table.Td>
                    <Table.Td>
                      <Badge size="xs" color={d.automated ? 'orange' : 'red'} variant="outline">
                        {d.automated ? 'Auto' : 'Manual'}
                      </Badge>
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs" c="dimmed">
                        {d.reason || '—'}
                      </Text>
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs" ff="monospace" c="dimmed">
                        {new Date(d.created_at).toLocaleString()}
                      </Text>
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs" ff="monospace" c="dimmed">
                        {d.expires_at ? new Date(d.expires_at).toLocaleString() : 'Never'}
                      </Text>
                    </Table.Td>
                    <Table.Td>
                      <Tooltip label={writable ? 'Unban' : 'Read-only mode'}>
                        <ActionIcon
                          size="sm"
                          variant="subtle"
                          color="red"
                          disabled={!writable}
                          onClick={() => handleDelete(d)}
                          aria-label={`Unban ${d.key}`}
                        >
                          <IconTrash size={15} />
                        </ActionIcon>
                      </Tooltip>
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </Table.ScrollContainer>
        )}
      </Card>

      <Modal opened={modalOpen} onClose={close} title="Add Enforcement Ban">
        <form onSubmit={handleAdd}>
          <Stack gap="sm">
            <Select
              label="Scope"
              data={scopes.map((s) => ({ value: s, label: s.toUpperCase() }))}
              value={scope}
              onChange={(v) => setScope(v ?? 'ip')}
              required
            />
            <TextInput
              label="Target Key"
              placeholder={scope === 'ip' ? '203.0.113.10' : scope === 'prefix' ? '203.0.113.0/24' : scope === 'asn' ? '64512' : 't13d1516h2_...'}
              value={key}
              onChange={(e) => setKey(e.currentTarget.value)}
              required
            />
            <TextInput
              label="TTL (optional)"
              description="Go duration such as 15m, 1h, 24h. Leave blank for permanent."
              placeholder="1h"
              value={ttl}
              onChange={(e) => setTtl(e.currentTarget.value)}
            />
            <TextInput
              label="Reason"
              placeholder="manual block"
              value={reason}
              onChange={(e) => setReason(e.currentTarget.value)}
            />
            <Group justify="flex-end" mt="sm">
              <Button variant="default" onClick={close}>
                Cancel
              </Button>
              <Button type="submit" color="red" loading={submitting}>
                Apply Ban
              </Button>
            </Group>
          </Stack>
        </form>
      </Modal>
    </Stack>
  );
}
