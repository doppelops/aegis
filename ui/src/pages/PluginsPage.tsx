import { useEffect, useState } from 'react';
import {
  ActionIcon,
  Alert,
  Badge,
  Box,
  Button,
  Code,
  Divider,
  Drawer,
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
  Tabs,
  TagsInput,
  Text,
  TextInput,
  Tooltip,
} from '@mantine/core';
import { notifications } from '@mantine/notifications';
import {
  IconAdjustmentsHorizontal,
  IconArrowDown,
  IconArrowUp,
  IconEdit,
  IconInfoCircle,
  IconListSearch,
  IconPlus,
  IconRefresh,
  IconTrash,
} from '@tabler/icons-react';
import {
  PluginAction,
  PluginCategory,
  PluginColumn,
  PluginField,
  PluginMetric,
  PluginPanel,
  PluginScalar,
  PluginStatus,
  PluginTableRow,
  api,
} from '../api/client';
import type { EventsPreset } from './EventsPage';
import { PageHeader } from '../components/PageHeader';
import { EnforceHint, useBlastRadius } from '../components/EnforceHint';
import { EmptyState, GroupHeading, KeyValueList, SectionCard, SemanticTone, StatGrid, StatusBadge } from '../components/ui';

type Value = PluginField['value'];
type DrawerTab = 'details' | 'settings';

interface Props {
  plugins: PluginPanel[];
  /** The signed-in user may change things and this Aegis takes changes from the Console. */
  canWrite: boolean;
  /** Why canWrite is false, in words the operator can act on. */
  readOnlyNote: string;
  onRefresh: () => Promise<void>;
  /** Puts a panel's new state in place at once (after a save or an action). */
  onReplace: (panel: PluginPanel) => void;
  /** Opens Events pre-filtered to a tag or watch query. */
  onFilterEvents?: (preset: EventsPreset) => void;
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

const MODE_LABELS: Record<string, { label: string; color: string }> = {
  off: { label: 'Off', color: 'gray' },
  observe: { label: 'Watch', color: 'yellow' },
  enforce: { label: 'Enforce', color: 'teal' },
};

/** Whether a metric is too long for a compact KPI number box and belongs in a readable status row. */
function isLongMetric(m: PluginMetric): boolean {
  return m.value.length > 22 || m.label.length > 26;
}

/** Whether a field should take full width inside the Settings drawer instead of sharing a 2-column row. */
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

/** Partition a panel's metrics into compact glance KPIs, secondary KPIs, and long-text status readings. */
function partitionMetrics(metrics: PluginMetric[]) {
  const longReadings: PluginMetric[] = [];
  const shortPrimary: PluginMetric[] = [];
  const shortSecondary: PluginMetric[] = [];
  for (const m of metrics) {
    if (isLongMetric(m)) {
      longReadings.push(m);
    } else if (m.secondary) {
      shortSecondary.push(m);
    } else {
      shortPrimary.push(m);
    }
  }
  const glance = shortPrimary.slice(0, 4);
  const secondary = [...shortPrimary.slice(4), ...shortSecondary];
  return { glance, secondary, longReadings };
}

/** The Add-ons page: uniform glance cards grouped by category, with a slide-out drawer for details & settings. */
export function PluginsPage({ plugins, canWrite, readOnlyNote, onRefresh, onReplace, onFilterEvents }: Props) {
  const [refreshing, setRefreshing] = useState(false);
  const [openDrawer, setOpenDrawer] = useState<{ id: string; tab: DrawerTab } | null>(null);

  const known = new Set<string>(CATEGORIES.map((c) => c.key));
  const groups = [
    ...CATEGORIES.map((c) => ({ key: c.key as string, label: c.label, panels: plugins.filter((p) => p.category === c.key) })),
    { key: 'other', label: 'Other', panels: plugins.filter((p) => !known.has(p.category)) },
  ].filter((g) => g.panels.length > 0);

  const activePanel = openDrawer ? plugins.find((p) => p.id === openDrawer.id) ?? null : null;

  const openEventsForTag = (tag: string) => {
    if (!onFilterEvents) return;
    setOpenDrawer(null);
    onFilterEvents({ tag, range: '24h' });
  };

  return (
    <div className="aegis-page">
      <PageHeader
        title="Add-ons"
        description="At-a-glance status for installed add-ons. Open any card to inspect details or adjust settings."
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
          <SimpleGrid
            cols={{ base: 1, md: g.panels.length === 1 ? 1 : 2, xl: Math.min(3, g.panels.length) }}
            spacing="md"
          >
            {g.panels.map((p) => (
              <GlanceCard
                key={p.id}
                panel={p}
                canWrite={canWrite}
                onReplace={onReplace}
                onOpen={(tab) => setOpenDrawer({ id: p.id, tab })}
                onOpenEvents={onFilterEvents ? openEventsForTag : undefined}
              />
            ))}
          </SimpleGrid>
        </Stack>
      ))}

      {activePanel && (
        <PanelDrawer
          key={activePanel.id}
          panel={activePanel}
          initialTab={openDrawer?.tab ?? 'details'}
          canWrite={canWrite}
          onClose={() => setOpenDrawer(null)}
          onReplace={onReplace}
          onRefresh={onRefresh}
          onOpenEvents={onFilterEvents ? openEventsForTag : undefined}
        />
      )}
    </div>
  );
}

function GlanceCard({
  panel,
  canWrite,
  onReplace,
  onOpen,
  onOpenEvents,
}: {
  panel: PluginPanel;
  canWrite: boolean;
  onReplace: (p: PluginPanel) => void;
  onOpen: (tab: DrawerTab) => void;
  onOpenEvents?: (tag: string) => void;
}) {
  const [savingMode, setSavingMode] = useState(false);
  const [confirming, setConfirming] = useState<PluginAction | null>(null);
  const [running, setRunning] = useState<string | null>(null);
  const [result, setResult] = useState<{ ok: boolean; message: string } | null>(null);
  // Watch → Enforce waits here until the operator has seen what the add-on tagged lately.
  const [pendingEnforce, setPendingEnforce] = useState(false);
  const blast = useBlastRadius(panel.events_tag, pendingEnforce);

  const editable = canWrite && panel.writable;
  const editableFields = panel.fields.filter((f) => !f.read_only);
  const readOnlyFields = panel.fields.filter((f) => f.read_only);
  const hasEditableFields = editableFields.length > 0;
  const status = STATUS[panel.status] ?? STATUS.warn;

  const { glance, secondary, longReadings } = partitionMetrics(panel.metrics);
  const modeFields = editableFields.filter((f) => f.kind === 'mode');
  const singleModeField = modeFields.length === 1 && modeFields[0].key === 'mode' ? modeFields[0] : null;
  const extraDetailCount = secondary.length + longReadings.length + readOnlyFields.length;

  const pickMode = (next: string) => {
    if (next === 'enforce' && String(singleModeField?.value ?? 'off') === 'observe' && panel.events_tag) {
      setPendingEnforce(true);
      return;
    }
    setPendingEnforce(false);
    void setQuickMode(next);
  };

  const setQuickMode = async (next: string) => {
    if (!singleModeField || !editable || savingMode || next === String(singleModeField.value ?? 'off')) return;
    setSavingMode(true);
    try {
      const updated = await api.updatePlugin(panel.id, { [singleModeField.key]: next });
      onReplace(updated);
      const label = MODES.find((m) => m.value === next)?.label ?? next;
      notifications.show({ color: 'teal', title: 'Saved', message: `${panel.title} set to ${label}.` });
    } catch (err) {
      notifications.show({ color: 'red', title: 'Save failed', message: err instanceof Error ? err.message : String(err) });
    } finally {
      setSavingMode(false);
    }
  };

  const runAction = async (a: PluginAction) => {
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

  return (
    <div className="aegis-addon-card">
      <SectionCard
        testId={`plugin-${panel.id}`}
        title={panel.title}
        description={
          panel.summary ? (
            <Tooltip label={panel.summary} withArrow multiline maw={360} openDelay={400}>
              <span className="aegis-addon-summary">{panel.summary}</span>
            </Tooltip>
          ) : undefined
        }
        rightSection={<StatusBadge tone={status.tone}>{panel.badge || status.label}</StatusBadge>}
        footer={
          <>
            <Group gap="xs">
              {panel.events_tag && onOpenEvents && (
                <Button
                  size="xs"
                  variant="light"
                  color={panel.status === 'observe' ? 'yellow' : undefined}
                  leftSection={<IconListSearch size={14} />}
                  onClick={() => onOpenEvents(panel.events_tag!)}
                >
                  View events
                </Button>
              )}
              {panel.actions.map((a) => (
                <Button
                  key={a.id}
                  variant="default"
                  size="xs"
                  title={a.help}
                  disabled={!canWrite || running !== null}
                  loading={running === a.id}
                  onClick={() => (a.confirm ? setConfirming(a) : void runAction(a))}
                >
                  {a.label}
                </Button>
              ))}
            </Group>
            <Group gap="xs">
              {hasEditableFields && extraDetailCount > 0 && (
                <Button size="xs" variant="subtle" color="gray" leftSection={<IconInfoCircle size={14} />} onClick={() => onOpen('details')}>
                  Details
                </Button>
              )}
              <Button
                size="xs"
                variant="default"
                leftSection={hasEditableFields ? <IconAdjustmentsHorizontal size={14} /> : <IconInfoCircle size={14} />}
                onClick={() => onOpen(hasEditableFields ? 'settings' : 'details')}
              >
                {hasEditableFields ? 'Configure' : 'Details'}
              </Button>
            </Group>
          </>
        }
      >
        {glance.length > 0 && (
          <StatGrid
            compact
            nested
            items={glance.map((m) => ({
              label: m.label,
              value: m.value,
              tooltip: m.events_tag && onOpenEvents ? `${m.detail ? `${m.detail} ` : ''}Click to view matching events.` : m.detail,
              onClick: m.events_tag && onOpenEvents ? () => onOpenEvents(m.events_tag!) : undefined,
            }))}
          />
        )}

        {singleModeField && (
          <Group justify="space-between" align="center" gap="xs" wrap="wrap">
            <Text size="xs" c="dimmed" fw={500}>
              Mode
            </Text>
            <SegmentedControl
              size="xs"
              data={MODES}
              value={String(singleModeField.value ?? 'off')}
              onChange={pickMode}
              disabled={!editable || savingMode}
              aria-label={`${panel.title} mode`}
            />
          </Group>
        )}

        {pendingEnforce && blast && String(singleModeField?.value ?? 'off') === 'observe' && (
          <EnforceHint
            state={blast}
            busy={savingMode}
            onReview={onOpenEvents ? () => onOpenEvents(panel.events_tag!) : undefined}
            onConfirm={() => void setQuickMode('enforce').then(() => setPendingEnforce(false))}
            onCancel={() => setPendingEnforce(false)}
          />
        )}

        {!singleModeField && modeFields.length > 0 && (
          <Group gap={6} wrap="wrap">
            {modeFields.map((mf) => {
              const info = MODE_LABELS[String(mf.value ?? 'off')] ?? MODE_LABELS.off;
              return (
                <Badge key={mf.key} size="xs" variant="light" color={info.color} tt="none">
                  {mf.label}: {info.label}
                </Badge>
              );
            })}
          </Group>
        )}

        {extraDetailCount > 0 && (
          <Text size="xs" c="dimmed" mt="auto">
            {secondary.length > 0 && longReadings.length > 0
              ? `${secondary.length} more breakdown counters & ${longReadings.length} status detail(s)`
              : secondary.length > 0
                ? `${secondary.length} breakdown counter${secondary.length === 1 ? '' : 's'} inside Details`
                : longReadings.length > 0
                  ? `${longReadings[0].label}: ${longReadings[0].value.slice(0, 48)}${longReadings[0].value.length > 48 ? '…' : ''}`
                  : `${readOnlyFields.length} status field${readOnlyFields.length === 1 ? '' : 's'} inside Details`}
          </Text>
        )}

        {result && (
          <Alert color={result.ok ? 'teal' : 'red'} variant="light" withCloseButton onClose={() => setResult(null)}>
            {result.message}
          </Alert>
        )}

        <Modal opened={confirming !== null} onClose={() => setConfirming(null)} title={confirming?.label ?? ''} size="sm">
          <Stack>
            <Text size="sm">{confirming?.confirm}</Text>
            <Group justify="flex-end">
              <Button variant="default" onClick={() => setConfirming(null)}>
                Cancel
              </Button>
              <Button onClick={() => confirming && void runAction(confirming)}>{confirming?.label}</Button>
            </Group>
          </Stack>
        </Modal>
      </SectionCard>
    </div>
  );
}

function PanelDrawer({
  panel,
  initialTab,
  canWrite,
  onClose,
  onReplace,
  onRefresh,
  onOpenEvents,
}: {
  panel: PluginPanel;
  initialTab: DrawerTab;
  canWrite: boolean;
  onClose: () => void;
  onReplace: (p: PluginPanel) => void;
  onRefresh: () => Promise<void>;
  onOpenEvents?: (tag: string) => void;
}) {
  const editableFields = panel.fields.filter((f) => !f.read_only);
  const readOnlyFields = panel.fields.filter((f) => f.read_only);
  const readOnlyScalars = readOnlyFields.filter((f) => f.kind !== 'table');
  const readOnlyTables = readOnlyFields.filter((f) => f.kind === 'table');
  const hasEditableFields = editableFields.length > 0;
  const hasTable = panel.fields.some((f) => f.kind === 'table');
  const [refreshingDrawer, setRefreshingDrawer] = useState(false);

  const [tab, setTab] = useState<DrawerTab>(hasEditableFields ? initialTab : 'details');
  const [draft, setDraft] = useState<Record<string, Value>>({});
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<{ ok: boolean; message: string } | null>(null);
  const [confirming, setConfirming] = useState<PluginAction | null>(null);
  const [running, setRunning] = useState<string | null>(null);

  useEffect(() => {
    setTab(hasEditableFields ? initialTab : 'details');
  }, [initialTab, hasEditableFields]);

  const editable = canWrite && panel.writable;
  const changed = Object.keys(draft).filter((k) => JSON.stringify(draft[k]) !== JSON.stringify(panel.fields.find((f) => f.key === k)?.value));
  const incomplete = changed.some((k) => draft[k] === '' && panel.fields.find((f) => f.key === k)?.kind === 'int');
  const status = STATUS[panel.status] ?? STATUS.warn;

  const { glance, secondary, longReadings } = partitionMetrics(panel.metrics);
  const sections = groupFields(editableFields);
  // A mode going from Watch to Enforce in this draft: show what it would have touched before Save.
  const enforcing = Boolean(panel.events_tag) && editableFields.some((f) => f.kind === 'mode' && f.value === 'observe' && draft[f.key] === 'enforce');
  const blast = useBlastRadius(panel.events_tag, enforcing);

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

  const runAction = async (a: PluginAction) => {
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

  const detailsBody = (
    <Stack gap="md">
      {panel.summary && (
        <Text size="sm" c="dimmed">
          {panel.summary}
        </Text>
      )}

      {glance.length > 0 && (
        <Stack gap="xs">
          <GroupHeading>Overview</GroupHeading>
          <StatGrid
            compact
            items={glance.map((m) => ({
              label: m.label,
              value: m.value,
              tooltip: m.events_tag && onOpenEvents ? `${m.detail ? `${m.detail} ` : ''}Click to view matching events.` : m.detail,
              onClick: m.events_tag && onOpenEvents ? () => onOpenEvents(m.events_tag!) : undefined,
            }))}
          />
        </Stack>
      )}

      {secondary.length > 0 && (
        <Stack gap="xs">
          <GroupHeading>Breakdown</GroupHeading>
          <StatGrid
            compact
            items={secondary.map((m) => ({
              label: m.label,
              value: m.value,
              tooltip: m.events_tag && onOpenEvents ? `${m.detail ? `${m.detail} ` : ''}Click to view matching events.` : m.detail,
              onClick: m.events_tag && onOpenEvents ? () => onOpenEvents(m.events_tag!) : undefined,
            }))}
          />
        </Stack>
      )}

      {(longReadings.length > 0 || readOnlyScalars.length > 0) && (
        <SectionCard title="Status & info">
          <KeyValueList
            items={[
              ...longReadings.map((m) => ({
                label: m.label,
                value: (
                  <Stack gap={2}>
                    <Code className="aegis-code-wrap">{m.value}</Code>
                    {m.detail && (
                      <Text size="xs" c="dimmed">
                        {m.detail}
                      </Text>
                    )}
                  </Stack>
                ),
              })),
              ...readOnlyScalars.map((f) => ({
                label: f.label,
                value: (
                  <Stack gap={2}>
                    <Code className="aegis-code-wrap">{f.value == null || f.value === '' ? '—' : String(f.value)}</Code>
                    {f.help && (
                      <Text size="xs" c="dimmed">
                        {f.help}
                      </Text>
                    )}
                  </Stack>
                ),
              })),
            ]}
          />
        </SectionCard>
      )}

      {(readOnlyTables.length > 0 || !hasEditableFields) && panel.actions.length > 0 && (
        <Stack gap="xs">
          <Group gap="xs" wrap="wrap">
            {panel.actions.map((a) => (
              <Button
                key={a.id}
                variant="default"
                size="xs"
                title={a.help}
                disabled={!canWrite || running !== null}
                loading={running === a.id}
                onClick={() => (a.confirm ? setConfirming(a) : void runAction(a))}
              >
                {a.label}
              </Button>
            ))}
          </Group>
          {result && (
            <Alert color={result.ok ? 'teal' : 'red'} variant="light" withCloseButton onClose={() => setResult(null)}>
              {result.message}
            </Alert>
          )}
        </Stack>
      )}

      {readOnlyTables.map((f) => (
        <ReadOnlyTableSection
          key={f.key}
          field={f}
          rows={Array.isArray(f.value) ? (f.value as PluginTableRow[]) : []}
        />
      ))}
    </Stack>
  );

  const settingsBody = (
    <Stack gap="md">
      {!panel.writable && (
        <Alert color="yellow" variant="light">
          {panel.read_only_reason || 'Read-only in the Console.'}
        </Alert>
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
                disabled={!editable || saving}
                onChange={(v) => setDraft((d) => ({ ...d, [row.items[0].key]: v }))}
              />
            ) : (
              <SimpleGrid key={`row-${ri}`} cols={{ base: 1, sm: 2 }} spacing="sm">
                {row.items.map((f) => (
                  <FieldControl
                    key={f.key}
                    field={f}
                    value={f.key in draft ? draft[f.key] : f.value}
                    disabled={!editable || saving}
                    onChange={(v) => setDraft((d) => ({ ...d, [f.key]: v }))}
                  />
                ))}
              </SimpleGrid>
            ),
          )}
        </Stack>
      ))}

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
      {enforcing && blast && <EnforceHint state={blast} onReview={onOpenEvents ? () => onOpenEvents(panel.events_tag!) : undefined} />}

      <div className="aegis-drawer-footer">
        <Group gap="xs">
          {panel.actions.map((a) => (
            <Button
              key={a.id}
              variant="default"
              size="xs"
              title={a.help}
              disabled={!canWrite || running !== null}
              loading={running === a.id}
              onClick={() => (a.confirm ? setConfirming(a) : void runAction(a))}
            >
              {a.label}
            </Button>
          ))}
        </Group>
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
      </div>
    </Stack>
  );

  return (
    <>
      <Drawer
        opened
        onClose={onClose}
        position="right"
        size={hasTable ? 'xl' : 'lg'}
        title={
          <Group gap="xs">
            <Text fw={600} size="md">
              {panel.title}
            </Text>
            <StatusBadge tone={status.tone}>{panel.badge || status.label}</StatusBadge>
            <Tooltip label="Refresh status" withArrow>
              <ActionIcon
                size="sm"
                variant="subtle"
                aria-label="Refresh status"
                loading={refreshingDrawer}
                onClick={() => {
                  setRefreshingDrawer(true);
                  void onRefresh().finally(() => setRefreshingDrawer(false));
                }}
              >
                <IconRefresh size={14} />
              </ActionIcon>
            </Tooltip>
          </Group>
        }
      >
        <Stack gap="md" data-testid={`plugin-drawer-${panel.id}`}>
          {panel.events_tag && onOpenEvents && (
            <Group justify="space-between" align="center" wrap="wrap">
              <Text size="xs" c="dimmed">
                Inspect requests tagged <Code>{panel.events_tag}</Code> in Events
              </Text>
              <Button
                size="xs"
                variant="light"
                color={panel.status === 'observe' ? 'yellow' : undefined}
                leftSection={<IconListSearch size={14} />}
                onClick={() => onOpenEvents(panel.events_tag!)}
              >
                View events
              </Button>
            </Group>
          )}

          {hasEditableFields ? (
            <Tabs value={tab} onChange={(v) => v && setTab(v as DrawerTab)}>
              <Tabs.List mb="md">
                <Tabs.Tab value="details" leftSection={<IconInfoCircle size={14} />}>
                  Details &amp; status
                </Tabs.Tab>
                <Tabs.Tab value="settings" leftSection={<IconAdjustmentsHorizontal size={14} />}>
                  Settings{changed.length > 0 ? ` (${changed.length})` : ''}
                </Tabs.Tab>
              </Tabs.List>
              <Tabs.Panel value="details">{detailsBody}</Tabs.Panel>
              <Tabs.Panel value="settings">{settingsBody}</Tabs.Panel>
            </Tabs>
          ) : (
            detailsBody
          )}
        </Stack>
      </Drawer>

      <Modal opened={confirming !== null} onClose={() => setConfirming(null)} title={confirming?.label ?? ''} size="sm">
        <Stack>
          <Text size="sm">{confirming?.confirm}</Text>
          <Group justify="flex-end">
            <Button variant="default" onClick={() => setConfirming(null)}>
              Cancel
            </Button>
            <Button onClick={() => confirming && void runAction(confirming)}>{confirming?.label}</Button>
          </Group>
        </Stack>
      </Modal>
    </>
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

function ReadOnlyTableSection({ field, rows }: { field: PluginField; rows: PluginTableRow[] }) {
  const columns = field.columns ?? [];
  const [selectedIdx, setSelectedIdx] = useState<number | null>(null);
  const summaryCols = columns.slice(0, 6);
  const activeRow = selectedIdx !== null && selectedIdx < rows.length ? rows[selectedIdx] : null;

  return (
    <SectionCard title={field.label} description={field.help}>
      {rows.length === 0 ? (
        <EmptyState title="No captured entries" description="Entries appear here automatically when capture is active." />
      ) : (
        <Stack gap="xs">
          <div className="aegis-table-wrap">
            <Table highlightOnHover>
              <Table.Thead>
                <Table.Tr>
                  {summaryCols.map((c) => (
                    <Table.Th key={c.key}>{c.label}</Table.Th>
                  ))}
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {rows.map((r, idx) => (
                  <Table.Tr
                    key={idx}
                    style={{ cursor: 'pointer', backgroundColor: selectedIdx === idx ? 'var(--mantine-color-blue-light)' : undefined }}
                    onClick={() => setSelectedIdx((cur) => (cur === idx ? null : idx))}
                  >
                    {summaryCols.map((c) => (
                      <Table.Td key={c.key}>{formatCellValue(c, r[c.key])}</Table.Td>
                    ))}
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </div>
          {activeRow && (
            <Stack gap="xs" p="xs" style={{ border: '1px solid var(--mantine-color-default-border)', borderRadius: 6 }}>
              <Group justify="space-between" align="center">
                <Text size="xs" fw={600}>
                  Row details
                </Text>
                <Button size="compact-xs" variant="subtle" color="gray" onClick={() => setSelectedIdx(null)}>
                  Close
                </Button>
              </Group>
              {columns.map((c) => {
                const raw = activeRow[c.key];
                const text = Array.isArray(raw) ? raw.join(', ') : raw == null ? '' : String(raw);
                if (!text) return null;
                return (
                  <div key={c.key}>
                    <Text size="xs" c="dimmed">
                      {c.label}
                    </Text>
                    {text.includes('\n') ? (
                      <Code block>{text}</Code>
                    ) : (
                      <Code className="aegis-code-wrap">{text}</Code>
                    )}
                  </div>
                );
              })}
            </Stack>
          )}
        </Stack>
      )}
    </SectionCard>
  );
}
