import { useEffect, useMemo, useState } from 'react';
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
import {
  ACTION_LABELS,
  ACTION_TONES,
  actionLabel,
  canAllow,
  DecisionAction,
  DURATIONS,
  expiresIn,
  SCOPE_PLACEHOLDERS,
  scopeLabel,
} from '../utils/decisions';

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
  const [action, setAction] = useState<DecisionAction>('deny');
  const [ttl, setTtl] = useState('1h');
  const [reason, setReason] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    setNow(Date.now()); // fresh list, fresh countdowns
    const id = window.setInterval(() => setNow(Date.now()), 30_000);
    return () => window.clearInterval(id);
  }, [decisions]);
  const allowOK = canAllow(scope);
  const scopeOptions = scopes.map((s) => ({ value: s, label: scopeLabel(s) }));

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
        action,
        ttl: ttl || undefined,
        reason: reason.trim() || undefined,
      });
      const span = DURATIONS.find((d) => d.value === ttl)?.label.toLowerCase() ?? ttl;
      notifications.show({ color: 'teal', title: `${ACTION_LABELS[action]} saved`, message: `${ACTION_LABELS[action]} ${scopeLabel(scope)} ${key.trim()} (${span})` });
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
      notifications.show({ color: 'teal', title: 'Removed', message: `${actionLabel(d.action)} on ${scopeLabel(d.scope)} ${d.key} removed` });
      onRefresh();
    } catch (err) {
      notifications.show({ color: 'red', title: 'Delete failed', message: err instanceof Error ? err.message : String(err) });
    }
  };

  const dc = dataCol<StoredDecision>;
  const dash = <Text size="xs" c="dimmed">-</Text>;
  const columns = [
    dc('scope', 'Scope', (d) => d.scope, (d) => <Badge size="xs" variant="default">{scopeLabel(d.scope)}</Badge>, { defaultVisible: true, width: 150 }),
    dc('action', 'Action', (d) => d.action, (d) => (d.action ? <StatusBadge size="xs" tone={ACTION_TONES[d.action as DecisionAction] ?? 'block'}>{actionLabel(d.action)}</StatusBadge> : dash), { defaultVisible: true, width: 100 }),
    dc('key', 'Target', (d) => d.key, (d) => <Code>{d.key}</Code>, { defaultVisible: true, width: 200, title: (d) => d.key }),
    dc('source', 'Source', (d) => (d.automated ? 'Auto' : 'Manual'), (d) => <Badge size="xs" variant="default">{d.automated ? 'Auto' : 'Manual'}</Badge>, { defaultVisible: true, width: 90 }),
    dc('reason', 'Reason', (d) => d.reason ?? '', (d) => <Text size="xs" c="dimmed" truncate="end">{d.reason || '-'}</Text>, { defaultVisible: true, width: 220, title: (d) => d.reason }),
    dc('created_at', 'Created', (d) => d.created_at, (d) => <Text size="xs" ff="monospace" c="dimmed">{new Date(d.created_at).toLocaleString()}</Text>, { defaultVisible: true, width: 160 }),
    dc('expires_at', 'Expires', (d) => d.expires_at ?? '9999', (d) => (
      <Text size="xs" c="dimmed" title={d.expires_at ? new Date(d.expires_at).toLocaleString() : undefined}>{expiresIn(d.expires_at, now)}</Text>
    ), { defaultVisible: true, width: 110 }),
    dc('remove', 'Remove', () => '', (d) => (
      <Tooltip label={writable ? 'Remove now' : 'Read-only mode'} withArrow>
        <span>
          <ActionIcon size="sm" variant="subtle" color="red" disabled={!writable} onClick={() => handleDelete(d)} aria-label={`Remove ${d.key}`}>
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
        description="Blocks, challenges and allows you set by hand, plus automatic trap and rate-limit bans. Temporary ones lift by themselves."
        rightSection={
          <Group gap="xs">
            <Button variant="default" size="xs" leftSection={<IconCloud size={14} />} onClick={onExportCloudflare}>
              Export for Cloudflare
            </Button>
            <Button variant="default" size="xs" leftSection={<IconRefresh size={14} />} onClick={onRefresh}>
              Refresh
            </Button>
            <Button size="xs" color="red" leftSection={<IconPlus size={14} />} disabled={!writable} onClick={open}>
              Add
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
            { label: 'Active', value: decisions.length.toLocaleString(), active: sourceFilter === 'all', onClick: () => setSourceFilter('all') },
            { label: 'Set by hand', value: manualCount.toLocaleString(), tone: manualCount > 0 ? 'red' : 'dimmed', active: sourceFilter === 'manual', onClick: () => setSourceFilter('manual') },
            { label: 'Automatic', value: autoCount.toLocaleString(), tone: autoCount > 0 ? 'yellow' : 'dimmed', active: sourceFilter === 'auto', onClick: () => setSourceFilter('auto') },
          ]}
        />
      )}

      <SectionCard title="Active">
        {decisions.length === 0 ? (
          <EmptyState
            title="Nothing active"
            description="Blocks, challenges and allows you add, and automatic trap and rate-limit bans, appear here."
          />
        ) : (
          <DataTable
            id="decisions"
            data={filtered}
            columns={columns}
            getRowId={(d) => `${d.scope}:${d.key}`}
            empty={<EmptyState title="Nothing matches this filter" />}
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
                    ...scopeOptions,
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

      <Modal opened={modalOpen} onClose={close} title="Block, challenge or allow">
        <form onSubmit={handleAdd}>
          <Stack gap="sm">
            <Select
              label={<FieldLabel label="Match by" tip="What to match: one address, a subnet, a network (ASN), a fingerprint, text in the User-Agent, or a country." />}
              data={scopeOptions}
              value={scope}
              allowDeselect={false}
              onChange={(v) => {
                const next = v ?? 'ip';
                setScope(next);
                if (action === 'allow' && !canAllow(next)) setAction('pow');
              }}
              required
            />
            <TextInput
              label={<FieldLabel label="Value" tip={scope === 'ua' ? 'Text the User-Agent contains, 3 to 64 characters; upper or lower case does not matter.' : 'Value to match for the chosen kind.'} />}
              placeholder={SCOPE_PLACEHOLDERS[scope] ?? ''}
              value={key}
              onChange={(e) => setKey(e.currentTarget.value)}
              required
            />
            <Stack gap={4}>
              <FieldLabel label="Action" tip="Block refuses the request. Challenge makes the visitor solve a proof-of-work puzzle once. Allow skips all checks." />
              <SegmentedControl
                value={action}
                onChange={(v) => setAction(v as DecisionAction)}
                data={(['deny', 'pow', 'allow'] as DecisionAction[]).map((a) => ({ value: a, label: ACTION_LABELS[a], disabled: a === 'allow' && !allowOK }))}
              />
              {!allowOK && (
                <Text size="xs" c="dimmed">
                  Allow is off for {scopeLabel(scope)}: anyone can send that, so allowing it would let anyone through.
                </Text>
              )}
            </Stack>
            <Stack gap={4}>
              <FieldLabel label="How long" tip="Temporary ones lift by themselves. Permanent stays until you remove it." />
              <SegmentedControl value={ttl} onChange={setTtl} data={DURATIONS} />
            </Stack>
            <TextInput
              label={<FieldLabel label="Reason" tip="Short note shown here and in events." />}
              placeholder="manual block"
              value={reason}
              onChange={(e) => setReason(e.currentTarget.value)}
            />
            <Group justify="flex-end" mt="sm">
              <Button variant="default" onClick={close}>
                Cancel
              </Button>
              <Button type="submit" color={action === 'allow' ? 'teal' : action === 'pow' ? 'yellow' : 'red'} loading={submitting}>
                {ACTION_LABELS[action]}
              </Button>
            </Group>
          </Stack>
        </form>
      </Modal>
    </div>
  );
}
