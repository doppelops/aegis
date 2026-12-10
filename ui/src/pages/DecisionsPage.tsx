import { useMemo, useState } from 'react';
import {
  ActionIcon,
  Alert,
  Badge,
  Button,
  Card,
  Code,
  Group,
  Modal,
  SegmentedControl,
  Select,
  Stack,
  Table,
  Text,
  TextInput,
  Tooltip,
} from '@mantine/core';
import { useDisclosure } from '@mantine/hooks';
import { notifications } from '@mantine/notifications';
import { IconCloud, IconPlus, IconRefresh, IconSearch, IconTrash } from '@tabler/icons-react';
import { api, StoredDecision } from '../api/client';
import { FieldLabel } from '../components/FieldLabel';
import { PageHeader } from '../components/PageHeader';

interface Props {
  decisions: StoredDecision[];
  writable: boolean;
  scopes: string[];
  onRefresh: () => void;
  onExportCloudflare: () => void;
}

export function DecisionsPage({ decisions, writable, scopes, onRefresh, onExportCloudflare }: Props) {
  const [modalOpen, { open, close }] = useDisclosure(false);
  const [query, setQuery] = useState('');
  const [sourceFilter, setSourceFilter] = useState<'all' | 'manual' | 'auto'>('all');
  const [scopeFilter, setScopeFilter] = useState<string>('all');

  const [scope, setScope] = useState<string>(scopes[0] || 'ip');
  const [key, setKey] = useState('');
  const [ttl, setTtl] = useState('1h');
  const [reason, setReason] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return decisions.filter((d) => {
      if (sourceFilter === 'manual' && d.automated) return false;
      if (sourceFilter === 'auto' && !d.automated) return false;
      if (scopeFilter !== 'all' && d.scope !== scopeFilter) return false;
      if (!q) return true;
      return d.key.toLowerCase().includes(q) || (d.reason ?? '').toLowerCase().includes(q);
    });
  }, [decisions, query, sourceFilter, scopeFilter]);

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
      notifications.show({ color: 'teal', title: 'Ban created', message: `${scope}:${key.trim()} denied` });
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
      notifications.show({ color: 'teal', title: 'Ban removed', message: `Unbanned ${d.scope}:${d.key}` });
      onRefresh();
    } catch (err) {
      notifications.show({ color: 'red', title: 'Delete failed', message: err instanceof Error ? err.message : String(err) });
    }
  };

  return (
    <Stack gap="md">
      <PageHeader
        title="Bans & blocks"
        description="Active manual operator bans and automatic rate-limit bans."
        rightSection={
          <Group gap="xs">
            <Button variant="light" size="xs" leftSection={<IconCloud size={14} />} onClick={onExportCloudflare}>
              Export for Cloudflare
            </Button>
            <Button variant="default" size="xs" leftSection={<IconRefresh size={14} />} onClick={onRefresh}>
              Refresh
            </Button>
            <Button size="xs" color="red" leftSection={<IconPlus size={14} />} disabled={!writable} onClick={open}>
              Add ban
            </Button>
          </Group>
        }
      />

      {!writable && (
        <Alert color="yellow" variant="light" py="xs">
          Read-only mode: enable <Code>server.admin.writable</Code> to add or remove bans.
        </Alert>
      )}

      {decisions.length > 0 && (
        <Card withBorder padding="sm">
          <Group gap="sm" wrap="wrap">
            <TextInput
              style={{ flex: 1, minWidth: 200 }}
              placeholder="Filter by key or reason..."
              leftSection={<IconSearch size={16} />}
              value={query}
              onChange={(e) => setQuery(e.currentTarget.value)}
            />
            <Select
              w={150}
              allowDeselect={false}
              value={scopeFilter}
              onChange={(v) => setScopeFilter(v ?? 'all')}
              data={[
                { value: 'all', label: 'All scopes' },
                ...scopes.map((s) => ({ value: s, label: s.toUpperCase() })),
              ]}
            />
            <SegmentedControl
              size="xs"
              value={sourceFilter}
              onChange={(v) => setSourceFilter(v as 'all' | 'manual' | 'auto')}
              data={[
                { value: 'all', label: 'All' },
                { value: 'manual', label: 'Manual' },
                { value: 'auto', label: 'Auto' },
              ]}
            />
          </Group>
        </Card>
      )}

      <Card withBorder padding="md">
        {filtered.length === 0 ? (
          <Text size="sm" c="dimmed">
            {decisions.length === 0 ? 'No active bans.' : 'No bans match the current filter.'}
          </Text>
        ) : (
          <Table.ScrollContainer minWidth={720}>
            <Table striped highlightOnHover verticalSpacing="xs">
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Scope</Table.Th>
                  <Table.Th>Target</Table.Th>
                  <Table.Th>Source</Table.Th>
                  <Table.Th>Reason</Table.Th>
                  <Table.Th>Created</Table.Th>
                  <Table.Th>Expires</Table.Th>
                  <Table.Th w={70}>Remove</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {filtered.map((d) => (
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
                        {d.reason || '-'}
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
                      <Tooltip label={writable ? 'Unban' : 'Read-only mode'} withArrow>
                        <span>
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
                        </span>
                      </Tooltip>
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </Table.ScrollContainer>
        )}
      </Card>

      <Modal opened={modalOpen} onClose={close} title="Add ban">
        <form onSubmit={handleAdd}>
          <Stack gap="sm">
            <Select
              label={<FieldLabel label="Scope" tip="What identifier to block: a single IP, CIDR prefix, ASN, or JA4 fingerprint." />}
              data={scopes.map((s) => ({ value: s, label: s.toUpperCase() }))}
              value={scope}
              allowDeselect={false}
              onChange={(v) => setScope(v ?? 'ip')}
              required
            />
            <TextInput
              label={<FieldLabel label="Target" tip="Value matching the selected scope." />}
              placeholder={scope === 'ip' ? '203.0.113.10' : scope === 'prefix' ? '203.0.113.0/24' : scope === 'asn' ? '64512' : 't13d1516h2_...'}
              value={key}
              onChange={(e) => setKey(e.currentTarget.value)}
              required
            />
            <TextInput
              label={<FieldLabel label="Duration" tip="Go duration such as 15m, 1h, or 24h. Leave blank for a permanent ban." />}
              placeholder="1h"
              value={ttl}
              onChange={(e) => setTtl(e.currentTarget.value)}
            />
            <TextInput
              label={<FieldLabel label="Reason" tip="Short note stored with the ban for audit logs." />}
              placeholder="manual block"
              value={reason}
              onChange={(e) => setReason(e.currentTarget.value)}
            />
            <Group justify="flex-end" mt="sm">
              <Button variant="default" onClick={close}>
                Cancel
              </Button>
              <Button type="submit" color="red" loading={submitting}>
                Apply ban
              </Button>
            </Group>
          </Stack>
        </form>
      </Modal>
    </Stack>
  );
}
