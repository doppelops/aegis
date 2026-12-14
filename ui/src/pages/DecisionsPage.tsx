import { useMemo, useState } from 'react';
import {
  ActionIcon,
  Alert,
  Badge,
  Button,
  Code,
  Group,
  Modal,
  SegmentedControl,
  Select,
  Stack,
  Text,
  TextInput,
  Tooltip,
} from '@mantine/core';
import { useDisclosure } from '@mantine/hooks';
import { notifications } from '@mantine/notifications';
import { IconCloud, IconPlus, IconRefresh, IconSearch, IconTrash } from '@tabler/icons-react';
import { api, StoredDecision } from '../api/client';
import { DataTable, dataCol } from '../components/DataTable';
import { FieldLabel } from '../components/FieldLabel';
import { PageHeader } from '../components/PageHeader';
import { EmptyState, SectionCard, StatGrid, StatusBadge } from '../components/ui';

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

  const manualCount = useMemo(() => decisions.filter((d) => !d.automated).length, [decisions]);
  const autoCount = decisions.length - manualCount;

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
      notifications.show({ color: 'teal', title: 'Ban created', message: `${scope}:${key.trim()} blocked` });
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

  const dc = dataCol<StoredDecision>;
  const dash = <Text size="xs" c="dimmed">-</Text>;
  const columns = [
    dc('scope', 'Scope', (d) => d.scope, (d) => <Badge size="xs" variant="default">{d.scope}</Badge>, { defaultVisible: true, width: 90 }),
    dc('key', 'Target', (d) => d.key, (d) => <Code>{d.key}</Code>, { defaultVisible: true, width: 200, title: (d) => d.key }),
    dc('source', 'Source', (d) => (d.automated ? 'Auto' : 'Manual'), (d) => <Badge size="xs" variant="default">{d.automated ? 'Auto' : 'Manual'}</Badge>, { defaultVisible: true, width: 90 }),
    dc('reason', 'Reason', (d) => d.reason ?? '', (d) => <Text size="xs" c="dimmed" truncate="end">{d.reason || '-'}</Text>, { defaultVisible: true, width: 220, title: (d) => d.reason }),
    dc('created_at', 'Created', (d) => d.created_at, (d) => <Text size="xs" ff="monospace" c="dimmed">{new Date(d.created_at).toLocaleString()}</Text>, { defaultVisible: true, width: 160 }),
    dc('expires_at', 'Expires', (d) => d.expires_at ?? '9999', (d) => <Text size="xs" ff="monospace" c="dimmed">{d.expires_at ? new Date(d.expires_at).toLocaleString() : 'Never'}</Text>, { defaultVisible: true, width: 160 }),
    dc('action', 'Action', (d) => d.action, (d) => (d.action ? <StatusBadge size="xs" tone="block">{d.action === 'deny' ? 'Ban' : d.action}</StatusBadge> : dash), { width: 90 }),
    dc('remove', 'Remove', () => '', (d) => (
      <Tooltip label={writable ? 'Unban' : 'Read-only mode'} withArrow>
        <span>
          <ActionIcon size="sm" variant="subtle" color="red" disabled={!writable} onClick={() => handleDelete(d)} aria-label={`Unban ${d.key}`}>
            <IconTrash size={15} />
          </ActionIcon>
        </span>
      </Tooltip>
    ), { defaultVisible: true, width: 76, fixed: true, pinRight: true }),
  ];

  return (
    <div className="aegis-page">
      <PageHeader
        title="Bans & blocks"
        description="Active manual bans and automatic trap or rate-limit bans."
        rightSection={
          <Group gap="xs">
            <Button variant="default" size="xs" leftSection={<IconCloud size={14} />} onClick={onExportCloudflare}>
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
        <StatGrid
          items={[
            { label: 'Active bans', value: decisions.length.toLocaleString(), active: sourceFilter === 'all', onClick: () => setSourceFilter('all') },
            { label: 'Manual bans', value: manualCount.toLocaleString(), tone: manualCount > 0 ? 'red' : 'dimmed', active: sourceFilter === 'manual', onClick: () => setSourceFilter('manual') },
            { label: 'Automatic bans', value: autoCount.toLocaleString(), tone: autoCount > 0 ? 'yellow' : 'dimmed', active: sourceFilter === 'auto', onClick: () => setSourceFilter('auto') },
          ]}
        />
      )}

      <SectionCard title="Active bans">
        {decisions.length === 0 ? (
          <EmptyState
            title="No active bans"
            description="Manual bans, trap auto-bans, and rate-limit bans appear here."
          />
        ) : (
          <DataTable
            id="decisions"
            data={filtered}
            columns={columns}
            getRowId={(d) => `${d.scope}:${d.key}`}
            empty={<EmptyState title="No bans match this filter" />}
            toolbar={
              <>
                <TextInput
                  size="xs"
                  w={240}
                  placeholder="Filter by IP, target, or reason..."
                  leftSection={<IconSearch size={14} />}
                  value={query}
                  onChange={(e) => setQuery(e.currentTarget.value)}
                />
                <Select
                  size="xs"
                  w={130}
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
                <Text size="xs" c="dimmed">
                  {filtered.length} of {decisions.length}
                </Text>
              </>
            }
          />
        )}
      </SectionCard>

      <Modal opened={modalOpen} onClose={close} title="Add ban">
        <form onSubmit={handleAdd}>
          <Stack gap="sm">
            <Select
              label={<FieldLabel label="Scope" tip="Identifier to block: a single IP, CIDR range, ASN, or TLS JA4 fingerprint." />}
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
              label={<FieldLabel label="Duration" tip="Duration such as 15m, 1h, or 24h. Leave blank for a permanent ban." />}
              placeholder="1h"
              value={ttl}
              onChange={(e) => setTtl(e.currentTarget.value)}
            />
            <TextInput
              label={<FieldLabel label="Reason" tip="Short note stored with the ban for logs." />}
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
    </div>
  );
}
