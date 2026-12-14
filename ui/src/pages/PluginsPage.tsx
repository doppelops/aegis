import { useState } from 'react';
import {
  ActionIcon,
  Alert,
  Badge,
  Box,
  Button,
  Code,
  Divider,
  Group,
  Modal,
  MultiSelect,
  NumberInput,
  SegmentedControl,
  Select,
  SimpleGrid,
  Stack,
  Switch,
  Table,
  TagsInput,
  Text,
  TextInput,
  Tooltip,
} from '@mantine/core';
import { notifications } from '@mantine/notifications';
import { IconArrowDown, IconArrowUp, IconEdit, IconPlus, IconRefresh, IconTrash } from '@tabler/icons-react';
import { PluginAction, PluginCategory, PluginColumn, PluginField, PluginPanel, PluginScalar, PluginStatus, PluginTableRow, api } from '../api/client';
import { PageHeader } from '../components/PageHeader';
import { EmptyState, GroupHeading, SectionCard, SemanticTone, StatGrid, StatusBadge } from '../components/ui';

type Value = PluginField['value'];

interface Props {
  plugins: PluginPanel[];
  /** The signed-in user may change things and this Aegis takes changes from the Console. */
  canWrite: boolean;
  /** Why canWrite is false, in words the operator can act on. */
  readOnlyNote: string;
  onRefresh: () => Promise<void>;
  /** Puts a panel's new state in place at once (after a save or an action). */
  onReplace: (panel: PluginPanel) => void;
}

const CATEGORIES: { key: PluginCategory; label: string }[] = [
  { key: 'system', label: 'System' },
  { key: 'protection', label: 'Protection' },
  { key: 'integrations', label: 'Integrations' },
];

const STATUS: Record<PluginStatus, { label: string; tone: SemanticTone }> = {
  ok: { label: 'Active', tone: 'active' },
  observe: { label: 'Watch', tone: 'watch' },
  off: { label: 'Off', tone: 'off' },
  warn: { label: 'Warning', tone: 'warn' },
  error: { label: 'Error', tone: 'error' },
};

const MODES = [
  { value: 'off', label: 'Off' },
  { value: 'observe', label: 'Watch' },
  { value: 'enforce', label: 'Enforce' },
];

/** Whether a field should take full card width instead of sharing a 2-column row. */
function isWideField(f: PluginField): boolean {
  return f.kind === 'mode' || f.kind === 'multi_select' || f.kind === 'string_list' || f.kind === 'table' || (f.kind === 'string' && !f.read_only);
}

/** Group consecutive fields sharing a section header, preserving order. */
function groupFields(fields: PluginField[]): { group: string; fields: PluginField[] }[] {
  const out: { group: string; fields: PluginField[] }[] = [];
  for (const f of fields) {
    const g = f.group ?? '';
    const last = out[out.length - 1];
    if (last && last.group === g) {
      last.fields.push(f);
    } else {
      out.push({ group: g, fields: [f] });
    }
  }
  return out;
}

/** Split a section's fields into alternating full-width rows and 2-column compact rows. */
function layoutFieldRows(fields: PluginField[]): { wide: boolean; items: PluginField[] }[] {
  const rows: { wide: boolean; items: PluginField[] }[] = [];
  for (const f of fields) {
    const wide = isWideField(f);
    const last = rows[rows.length - 1];
    if (!wide && last && !last.wide) {
      last.items.push(f);
    } else {
      rows.push({ wide, items: [f] });
    }
  }
  return rows;
}

/** The Add-ons page: one structured card per plugin panel, grouped by category. Hidden when none exist. */
export function PluginsPage({ plugins, canWrite, readOnlyNote, onRefresh, onReplace }: Props) {
  const [refreshing, setRefreshing] = useState(false);
  const known = new Set<string>(CATEGORIES.map((c) => c.key));
  const groups = [
    ...CATEGORIES.map((c) => ({ key: c.key as string, label: c.label, panels: plugins.filter((p) => p.category === c.key) })),
    { key: 'other', label: 'Other', panels: plugins.filter((p) => !known.has(p.category)) },
  ].filter((g) => g.panels.length > 0);

  return (
    <div className="aegis-page">
      <PageHeader
        title="Add-ons"
        description="Installed add-on modules, live status, and configurable settings."
        rightSection={
          <Button
            variant="default"
            size="sm"
            leftSection={<IconRefresh size={15} />}
            loading={refreshing}
            onClick={() => {
              setRefreshing(true);
              void onRefresh().finally(() => setRefreshing(false));
            }}
          >
            Refresh
          </Button>
        }
      />
      {!canWrite && (
        <Alert color="yellow" variant="light">
          {readOnlyNote}
        </Alert>
      )}
      {groups.map((g) => (
        <Stack key={g.key} gap="xs">
          <GroupHeading>{g.label}</GroupHeading>
          <SimpleGrid cols={{ base: 1, lg: g.panels.length === 1 ? 1 : 2 }} spacing="md">
            {g.panels.map((p) => {
              const hasTable = p.fields.some((f) => f.kind === 'table');
              return (
                <div key={p.id} className={hasTable ? 'aegis-span-full' : undefined}>
                  <PanelCard panel={p} canWrite={canWrite} onReplace={onReplace} />
                </div>
              );
            })}
          </SimpleGrid>
        </Stack>
      ))}
    </div>
  );
}

function PanelCard({ panel, canWrite, onReplace }: { panel: PluginPanel; canWrite: boolean; onReplace: (p: PluginPanel) => void }) {
  const [draft, setDraft] = useState<Record<string, Value>>({});
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<{ ok: boolean; message: string } | null>(null);
  const [confirming, setConfirming] = useState<PluginAction | null>(null);
  const [running, setRunning] = useState<string | null>(null);

  const editable = canWrite && panel.writable;
  const hasEditableFields = panel.fields.some((f) => !f.read_only);
  const changed = Object.keys(draft).filter((k) => JSON.stringify(draft[k]) !== JSON.stringify(panel.fields.find((f) => f.key === k)?.value));
  const incomplete = changed.some((k) => draft[k] === '' && panel.fields.find((f) => f.key === k)?.kind === 'int');
  const status = STATUS[panel.status] ?? STATUS.warn;

  const save = async () => {
    setSaving(true);
    setError(null);
    try {
      const values = Object.fromEntries(changed.map((k) => [k, draft[k]]));
      onReplace(await api.updatePlugin(panel.id, values));
      setDraft({});
      notifications.show({ color: 'teal', title: 'Saved', message: `${panel.title} updated.` });
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSaving(false);
    }
  };

  const run = async (a: PluginAction) => {
    setConfirming(null);
    setRunning(a.id);
    setResult(null);
    try {
      const res = await api.invokePluginAction(panel.id, a.id);
      setResult({ ok: res.ok, message: res.message || (res.ok ? `${a.label}: done.` : `${a.label} did not succeed.`) });
      if (res.state) onReplace(res.state);
    } catch (err) {
      setResult({ ok: false, message: err instanceof Error ? err.message : String(err) });
    } finally {
      setRunning(null);
    }
  };

  const sections = groupFields(panel.fields);
  const showFooter = hasEditableFields || panel.actions.length > 0;

  return (
    <SectionCard
      testId={`plugin-${panel.id}`}
      title={panel.title}
      description={panel.summary}
      rightSection={<StatusBadge tone={status.tone}>{panel.badge || status.label}</StatusBadge>}
      footer={
        showFooter ? (
          <>
            <Group gap="xs">
              {panel.actions.map((a) => (
                <Button
                  key={a.id}
                  variant="default"
                  size="xs"
                  title={a.help}
                  disabled={!canWrite || running !== null}
                  loading={running === a.id}
                  onClick={() => (a.confirm ? setConfirming(a) : void run(a))}
                >
                  {a.label}
                </Button>
              ))}
            </Group>
            {hasEditableFields && (
              <Group gap="xs">
                {changed.length > 0 && (
                  <Button variant="subtle" color="gray" size="xs" onClick={() => setDraft({})} disabled={saving}>
                    Reset
                  </Button>
                )}
                <Button size="xs" onClick={() => void save()} loading={saving} disabled={!editable || changed.length === 0 || incomplete}>
                  Save
                </Button>
              </Group>
            )}
          </>
        ) : undefined
      }
    >
      <Stack gap="md">
        {panel.metrics.length > 0 && (
          <StatGrid
            compact
            nested
            items={panel.metrics.map((m) => ({
              label: m.label,
              value: m.value,
              tooltip: m.detail,
            }))}
          />
        )}

        {sections.map((sec, si) => (
          <Stack key={`${sec.group}-${si}`} gap="sm">
            {sec.group && <Divider label={<GroupHeading>{sec.group}</GroupHeading>} labelPosition="left" />}
            {layoutFieldRows(sec.fields).map((row, ri) =>
              row.wide ? (
                <FieldControl
                  key={row.items[0].key}
                  field={row.items[0]}
                  value={row.items[0].key in draft ? draft[row.items[0].key] : row.items[0].value}
                  disabled={!editable || Boolean(row.items[0].read_only) || saving}
                  onChange={(v) => setDraft((d) => ({ ...d, [row.items[0].key]: v }))}
                />
              ) : (
                <SimpleGrid key={`row-${ri}`} cols={{ base: 1, sm: 2 }} spacing="sm">
                  {row.items.map((f) => (
                    <FieldControl
                      key={f.key}
                      field={f}
                      value={f.key in draft ? draft[f.key] : f.value}
                      disabled={!editable || Boolean(f.read_only) || saving}
                      onChange={(v) => setDraft((d) => ({ ...d, [f.key]: v }))}
                    />
                  ))}
                </SimpleGrid>
              ),
            )}
          </Stack>
        ))}

        {hasEditableFields && !panel.writable && (
          <Text size="xs" c="dimmed">
            {panel.read_only_reason || 'Read-only in the Console.'}
          </Text>
        )}
        {error && (
          <Alert color="red" variant="light" title="Save failed">
            {error}
          </Alert>
        )}
        {result && (
          <Alert color={result.ok ? 'teal' : 'red'} variant="light" withCloseButton onClose={() => setResult(null)}>
            {result.message}
          </Alert>
        )}
      </Stack>

      <Modal opened={confirming !== null} onClose={() => setConfirming(null)} title={confirming?.label ?? ''} size="sm">
        <Stack>
          <Text size="sm">{confirming?.confirm}</Text>
          <Group justify="flex-end">
            <Button variant="default" onClick={() => setConfirming(null)}>
              Cancel
            </Button>
            <Button onClick={() => confirming && void run(confirming)}>{confirming?.label}</Button>
          </Group>
        </Stack>
      </Modal>
    </SectionCard>
  );
}

function FieldControl({ field, value, disabled, onChange }: { field: PluginField; value: Value; disabled: boolean; onChange: (v: Value) => void }) {
  const common = { label: field.label, description: field.help, disabled, size: 'xs' as const };
  if (field.read_only && field.kind === 'string') {
    return (
      <Stack gap={3}>
        <Text size="xs" c="dimmed" fw={500}>
          {field.label}
        </Text>
        <Code className="aegis-code-wrap">{value == null || value === '' ? '—' : String(value)}</Code>
        {field.help && (
          <Text size="xs" c="dimmed">
            {field.help}
          </Text>
        )}
      </Stack>
    );
  }
  switch (field.kind) {
    case 'mode':
      return (
        <Stack gap={4}>
          <Text size="xs" fw={500}>
            {field.label}
          </Text>
          {field.help && (
            <Text size="xs" c="dimmed">
              {field.help}
            </Text>
          )}
          <SegmentedControl size="xs" data={MODES} value={String(value ?? 'off')} onChange={onChange} disabled={disabled} aria-label={field.label} />
        </Stack>
      );
    case 'bool':
      return (
        <Box pt={4}>
          <Switch {...common} checked={Boolean(value)} onChange={(e) => onChange(e.currentTarget.checked)} />
        </Box>
      );
    case 'int':
      return (
        <NumberInput
          {...common}
          value={typeof value === 'number' ? value : ''}
          min={field.min}
          max={field.max}
          rightSection={field.unit ? <Text size="xs" c="dimmed">{field.unit}</Text> : undefined}
          rightSectionWidth={field.unit ? Math.max(36, field.unit.length * 8 + 16) : undefined}
          hideControls={Boolean(field.unit)}
          allowDecimal={false}
          clampBehavior="strict"
          onChange={(v) => onChange(typeof v === 'number' ? v : '')}
        />
      );
    case 'select':
      return (
        <Select {...common} data={field.options ?? []} value={value == null ? null : String(value)} allowDeselect={false} onChange={(v) => v !== null && onChange(v)} />
      );
    case 'multi_select':
      return (
        <MultiSelect {...common} data={field.options ?? []} value={Array.isArray(value) ? (value as string[]) : []} onChange={onChange} clearable searchable placeholder={disabled ? undefined : 'Select one or more'} />
      );
    case 'string_list':
      return (
        <TagsInput
          {...common}
          value={Array.isArray(value) ? (value as string[]) : []}
          onChange={onChange}
          maxTags={256}
          maxLength={256}
          allowDuplicates={false}
          placeholder={disabled ? undefined : 'Type and press Enter'}
        />
      );
    case 'table':
      return (
        <TableFieldControl
          field={field}
          rows={Array.isArray(value) ? (value as PluginTableRow[]) : []}
          disabled={disabled}
          onChange={onChange}
        />
      );
    default:
      return <TextInput {...common} value={value == null ? '' : String(value)} maxLength={1024} onChange={(e) => onChange(e.currentTarget.value)} />;
  }
}

function defaultRowFor(columns: PluginColumn[]): PluginTableRow {
  const row: PluginTableRow = {};
  for (const c of columns) {
    if (c.default !== undefined) row[c.key] = Array.isArray(c.default) ? [...c.default] : c.default;
    else if (c.kind === 'string_list' || c.kind === 'multi_select') row[c.key] = [];
    else if (c.kind === 'bool') row[c.key] = false;
    else if (c.kind === 'int') row[c.key] = c.min ?? 1;
    else if (c.kind === 'select') row[c.key] = c.options?.[0]?.value ?? '';
    else if (c.kind === 'mode') row[c.key] = 'observe';
    else row[c.key] = '';
  }
  return row;
}

function formatCellValue(col: PluginColumn, val: PluginScalar | undefined): React.ReactNode {
  if (val === undefined || val === null || val === '') return <Text size="xs" c="dimmed">-</Text>;
  if (Array.isArray(val)) {
    if (val.length === 0) return <Text size="xs" c="dimmed">-</Text>;
    return (
      <Group gap={4} wrap="wrap">
        {val.map((v) => (
          <Badge key={v} size="xs" variant="default">
            {v}
          </Badge>
        ))}
      </Group>
    );
  }
  if (typeof val === 'boolean') return <Badge size="xs" variant="default">{val ? 'Yes' : 'No'}</Badge>;
  if (col.kind === 'select') {
    const label = col.options?.find((o) => o.value === String(val))?.label ?? String(val);
    return <Badge size="xs" variant="default">{label}</Badge>;
  }
  if (col.kind === 'int' && col.unit) return <Code>{`${val} ${col.unit}`}</Code>;
  return <Code>{String(val)}</Code>;
}

function TableFieldControl({
  field,
  rows,
  disabled,
  onChange,
}: {
  field: PluginField;
  rows: PluginTableRow[];
  disabled: boolean;
  onChange: (v: PluginTableRow[]) => void;
}) {
  const columns = field.columns ?? [];
  const [editIdx, setEditIdx] = useState<number | null>(null);
  const [modalOpen, setModalOpen] = useState(false);
  const [rowDraft, setRowDraft] = useState<PluginTableRow>({});

  const openAdd = () => {
    setEditIdx(null);
    setRowDraft(defaultRowFor(columns));
    setModalOpen(true);
  };

  const openEdit = (idx: number) => {
    setEditIdx(idx);
    setRowDraft({ ...defaultRowFor(columns), ...rows[idx] });
    setModalOpen(true);
  };

  const saveRow = (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned: PluginTableRow = {};
    for (const c of columns) {
      const v = rowDraft[c.key];
      if (c.kind === 'int' && (v === '' || v === null || v === undefined)) continue;
      cleaned[c.key] = v ?? (c.kind === 'string_list' || c.kind === 'multi_select' ? [] : '');
    }
    const next = [...rows];
    if (editIdx === null) next.push(cleaned);
    else next[editIdx] = cleaned;
    onChange(next);
    setModalOpen(false);
  };

  const moveRow = (idx: number, dir: -1 | 1) => {
    const target = idx + dir;
    if (target < 0 || target >= rows.length) return;
    const next = [...rows];
    [next[idx], next[target]] = [next[target], next[idx]];
    onChange(next);
  };

  const summaryCols = columns.slice(0, 6);

  return (
    <Stack gap="xs">
      <Group justify="space-between" align="flex-end" wrap="wrap" gap="xs">
        <div>
          <Text size="xs" fw={600}>
            {field.label}
          </Text>
          {field.help && (
            <Text size="xs" c="dimmed">
              {field.help}
            </Text>
          )}
        </div>
        <Button size="xs" variant="default" leftSection={<IconPlus size={14} />} disabled={disabled} onClick={openAdd}>
          Add rule
        </Button>
      </Group>

      {rows.length === 0 ? (
        <EmptyState title="No rules configured yet" description="Click Add rule to create one, then click Save." />
      ) : (
        <div className="aegis-table-wrap">
          <Table highlightOnHover>
            <Table.Thead>
              <Table.Tr>
                {summaryCols.map((c) => (
                  <Table.Th key={c.key}>{c.label}</Table.Th>
                ))}
                <Table.Th w={116}>Actions</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {rows.map((r, idx) => (
                <Table.Tr key={`${String(r.name ?? idx)}-${idx}`}>
                  {summaryCols.map((c) => (
                    <Table.Td key={c.key}>{formatCellValue(c, r[c.key])}</Table.Td>
                  ))}
                  <Table.Td>
                    <Group gap={2} wrap="nowrap">
                      <Tooltip label="Move up" withArrow>
                        <span>
                          <ActionIcon size="sm" variant="subtle" disabled={disabled || idx === 0} onClick={() => moveRow(idx, -1)} aria-label="Move up">
                            <IconArrowUp size={14} />
                          </ActionIcon>
                        </span>
                      </Tooltip>
                      <Tooltip label="Move down" withArrow>
                        <span>
                          <ActionIcon size="sm" variant="subtle" disabled={disabled || idx === rows.length - 1} onClick={() => moveRow(idx, 1)} aria-label="Move down">
                            <IconArrowDown size={14} />
                          </ActionIcon>
                        </span>
                      </Tooltip>
                      <Tooltip label="Edit rule" withArrow>
                        <ActionIcon size="sm" variant="subtle" disabled={disabled} onClick={() => openEdit(idx)} aria-label="Edit rule">
                          <IconEdit size={14} />
                        </ActionIcon>
                      </Tooltip>
                      <Tooltip label="Remove rule" withArrow>
                        <ActionIcon
                          size="sm"
                          variant="subtle"
                          color="red"
                          disabled={disabled}
                          onClick={() => onChange(rows.filter((_, i) => i !== idx))}
                          aria-label="Remove rule"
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

      <Modal opened={modalOpen} onClose={() => setModalOpen(false)} title={editIdx === null ? `Add ${field.label.toLowerCase()}` : `Edit ${field.label.toLowerCase()}`} size="lg">
        <form onSubmit={saveRow}>
          <Stack gap="sm">
            {columns.map((col) => (
              <FieldControl
                key={col.key}
                field={{ ...col, value: rowDraft[col.key] ?? null }}
                value={rowDraft[col.key] ?? null}
                disabled={disabled}
                onChange={(v) => setRowDraft((d) => ({ ...d, [col.key]: v as PluginScalar }))}
              />
            ))}
            <Group justify="flex-end" mt="xs">
              <Button variant="default" onClick={() => setModalOpen(false)}>
                Cancel
              </Button>
              <Button type="submit">{editIdx === null ? 'Add to list' : 'Update row'}</Button>
            </Group>
          </Stack>
        </form>
      </Modal>
    </Stack>
  );
}
