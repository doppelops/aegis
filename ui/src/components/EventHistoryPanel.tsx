import { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  Badge,
  Button,
  Card,
  Checkbox,
  Code,
  Divider,
  Group,
  Modal,
  MultiSelect,
  NumberInput,
  Paper,
  Select,
  SimpleGrid,
  Stack,
  Switch,
  Text,
  TextInput,
  Tooltip,
} from '@mantine/core';
import { useDisclosure } from '@mantine/hooks';
import { IconInfoCircle, IconLock, IconRefresh, IconTrash } from '@tabler/icons-react';
import {
  CANONICAL_EVENT_KINDS,
  EventHistoryStats,
  PruneEventsResult,
  api,
  formatAge,
  formatBytes,
} from '../api/client';
import {
  AegisConfig,
  EventHistoryBackend,
  EventHistoryConfig,
  EventOutputConfig,
  EventOutputScope,
  effectiveAllowedSamplePercent,
  historyBackendLabel,
  isDatabaseHistoryBackend,
  isPersistentHistoryBackend,
} from '../api/configTypes';
import { FieldLabel } from './FieldLabel';

interface Props {
  draft: AegisConfig;
  canPrune?: boolean;
  onChange: (updater: (c: AegisConfig) => void) => void;
  onEventsPruned?: () => void;
}

const SERVER_ONLY_HINT = 'Change in aegis.yaml on the server';

const BACKEND_OPTIONS: { value: EventHistoryBackend; label: string }[] = [
  { value: 'memory', label: 'In-memory only (resets on restart)' },
  { value: 'file', label: 'Built-in file (embedded bbolt)' },
  { value: 'sqlite', label: 'SQLite database (local file)' },
  { value: 'postgres', label: 'PostgreSQL / TimescaleDB' },
  { value: 'mysql', label: 'MySQL / MariaDB' },
  { value: 'clickhouse', label: 'ClickHouse' },
];

const WEB_EVENT_KINDS = CANONICAL_EVENT_KINDS.filter((k) => k !== 'firewall.drop');

const DEFAULT_WEB_RECORD_KINDS = [
  'request.denied',
  'challenge.issued',
  'challenge.solved',
  'challenge.failed',
  'token.binding_mismatch',
  'token.replayed',
  'verify.probe',
];

const OUTPUT_SCOPE_OPTIONS: { value: EventOutputScope; label: string }[] = [
  { value: 'all', label: 'All events' },
  { value: 'web', label: 'Website only' },
  { value: 'ingested', label: 'Ingested only' },
];

const PRUNE_AGE_OPTIONS = [
  { value: '', label: 'All matching events' },
  { value: '1h', label: 'Older than 1 hour' },
  { value: '6h', label: 'Older than 6 hours' },
  { value: '24h', label: 'Older than 24 hours' },
  { value: '168h', label: 'Older than 7 days' },
];

function defaultHistory(): EventHistoryConfig {
  return {
    backend: 'memory',
    keep: '168h',
    max_events: 100000,
    record: {
      kinds: [...DEFAULT_WEB_RECORD_KINDS],
    },
  };
}

export function EventHistoryPanel({ draft, canPrune = false, onChange, onEventsPruned }: Props) {
  const history: EventHistoryConfig = draft.events?.history ?? defaultHistory();
  const outputs: EventOutputConfig[] = draft.events?.outputs ?? [];
  const backend: EventHistoryBackend = history.backend ?? 'memory';
  const isPersistent = isPersistentHistoryBackend(backend);
  const isDB = isDatabaseHistoryBackend(backend);
  const isClickHouse = backend === 'clickhouse';
  const isServerDB = backend === 'postgres' || backend === 'mysql' || isClickHouse;
  const isFileOrSQLite = backend === 'file' || backend === 'sqlite';

  const ingested = history.ingested ?? {};
  const ingestedEnabled =
    ingested.enabled !== undefined
      ? ingested.enabled
      : history.record?.kinds === undefined || history.record.kinds.includes('firewall.drop');
  const ingestedKeep = ingested.keep && ingested.keep !== '0s' ? ingested.keep : '';
  const ingestedMaxEvents: number | string =
    typeof ingested.max_events === 'number' && ingested.max_events > 0 ? ingested.max_events : '';

  const rawSamplePct = history.record?.allowed_sample_percent;
  const samplePctValue: number | string =
    typeof rawSamplePct === 'number' && !Number.isNaN(rawSamplePct) ? rawSamplePct : '';
  const effectiveSamplePct = effectiveAllowedSamplePercent(history);
  const hasServerDSN = Boolean(history.dsn_env || history.dsn_file);

  const webRecordKinds = (history.record?.kinds ?? DEFAULT_WEB_RECORD_KINDS).filter((k) => k !== 'firewall.drop');

  // Live storage stats & prune modal state
  const [stats, setStats] = useState<EventHistoryStats | null>(null);
  const [loadingStats, setLoadingStats] = useState(false);
  const [pruneOpen, { open: openPrune, close: closePrune }] = useDisclosure(false);
  const [pruneScope, setPruneScope] = useState<'ingested' | 'all'>('ingested');
  const [pruneOlderThan, setPruneOlderThan] = useState('');
  const [pruneCounts, setPruneCounts] = useState(false);
  const [pruneCompact, setPruneCompact] = useState(true);
  const [pruning, setPruning] = useState(false);
  const [pruneResult, setPruneResult] = useState<PruneEventsResult | null>(null);
  const [pruneErr, setPruneErr] = useState<string | null>(null);

  const loadStats = useCallback(async (signal?: AbortSignal) => {
    setLoadingStats(true);
    try {
      const s = await api.getEventStats(signal);
      setStats(s);
    } catch {
      // Soft fallback when running against an older node without /api/v1/events/stats.
      setStats(null);
    } finally {
      setLoadingStats(false);
    }
  }, []);

  useEffect(() => {
    const ac = new AbortController();
    void loadStats(ac.signal);
    return () => ac.abort();
  }, [loadStats]);

  const updateHistory = (fn: (h: EventHistoryConfig) => void) => {
    onChange((c) => {
      if (!c.events) c.events = {};
      if (!c.events.history) c.events.history = defaultHistory();
      fn(c.events.history);
    });
  };

  const updateIngested = (fn: (ing: NonNullable<EventHistoryConfig['ingested']>) => void) => {
    updateHistory((h) => {
      if (!h.ingested) h.ingested = { enabled: true };
      fn(h.ingested);
    });
  };

  const updateOutput = (idx: number, fn: (o: EventOutputConfig) => void) => {
    onChange((c) => {
      if (!c.events?.outputs?.[idx]) return;
      fn(c.events.outputs[idx]);
    });
  };

  const handleOpenPrune = (defaultScope: 'ingested' | 'all' = 'ingested') => {
    setPruneScope(defaultScope);
    setPruneOlderThan('');
    setPruneCounts(false);
    setPruneCompact(true);
    setPruneErr(null);
    openPrune();
  };

  const runPrune = async () => {
    setPruning(true);
    setPruneErr(null);
    setPruneResult(null);
    try {
      const res = await api.pruneEvents({
        scope: pruneScope,
        older_than: pruneOlderThan || undefined,
        include_counts: pruneCounts,
        compact: isFileOrSQLite ? pruneCompact : false,
      });
      setPruneResult(res);
      closePrune();
      await loadStats();
      onEventsPruned?.();
    } catch (err) {
      setPruneErr(err instanceof Error ? err.message : String(err));
    } finally {
      setPruning(false);
    }
  };

  const liveBackend = stats?.backend ?? backend;
  const liveFileOrSQLite = liveBackend === 'file' || liveBackend === 'sqlite';

  return (
    <Stack gap="md">
      <Card withBorder padding="md">
        <Stack gap="sm">
          <Group justify="space-between" align="center" wrap="wrap" gap="sm">
            <div>
              <Text fw={600}>Live storage</Text>
              <Text size="xs" c="dimmed">
                Current event counts and disk space used by this Aegis node.
              </Text>
            </div>
            <Group gap="xs">
              <Button
                size="xs"
                variant="subtle"
                loading={loadingStats}
                leftSection={<IconRefresh size={14} />}
                onClick={() => void loadStats()}
              >
                Refresh
              </Button>
              <Tooltip
                label={canPrune ? 'Delete old or saved logs and reclaim space' : 'Requires admin write access'}
                withArrow
              >
                <span>
                  <Button
                    size="xs"
                    variant="light"
                    color="red"
                    disabled={!canPrune}
                    leftSection={<IconTrash size={14} />}
                    onClick={() => handleOpenPrune('ingested')}
                  >
                    Prune logs...
                  </Button>
                </span>
              </Tooltip>
            </Group>
          </Group>

          {stats ? (
            <SimpleGrid cols={{ base: 1, sm: stats.disk_bytes !== undefined ? 3 : 2 }} spacing="sm">
              {stats.disk_bytes !== undefined && (
                <Paper withBorder p="sm" radius="md">
                  <Text size="xs" c="dimmed">
                    Disk usage ({historyBackendLabel(stats.backend)})
                  </Text>
                  <Text size="lg" fw={700}>
                    {formatBytes(stats.disk_bytes)}
                  </Text>
                  <Text size="xs" c="dimmed">
                    Local history file
                  </Text>
                </Paper>
              )}
              <Paper withBorder p="sm" radius="md">
                <Text size="xs" c="dimmed">
                  Website events saved
                </Text>
                <Text size="lg" fw={700}>
                  {stats.web_events.toLocaleString()}
                  {stats.web_max_events ? (
                    <Text span size="xs" fw={400} c="dimmed">
                      {' '}
                      / {stats.web_max_events.toLocaleString()}
                    </Text>
                  ) : null}
                </Text>
                <Text size="xs" c="dimmed">
                  {stats.oldest_web ? `Oldest: ${formatAge(stats.oldest_web)}` : 'No website events saved'}
                </Text>
              </Paper>
              <Paper withBorder p="sm" radius="md">
                <Group justify="space-between" align="center" gap="xs">
                  <Text size="xs" c="dimmed">
                    Ingested logs saved
                  </Text>
                  <Badge size="xs" variant="light" color={stats.ingested_enabled ? 'teal' : 'gray'}>
                    {stats.ingested_enabled ? 'Saving' : 'Paused'}
                  </Badge>
                </Group>
                <Text size="lg" fw={700}>
                  {stats.ingested_events.toLocaleString()}
                  {stats.ingested_max_events ? (
                    <Text span size="xs" fw={400} c="dimmed">
                      {' '}
                      / {stats.ingested_max_events.toLocaleString()}
                    </Text>
                  ) : null}
                </Text>
                <Text size="xs" c="dimmed">
                  {stats.oldest_ingested ? `Oldest: ${formatAge(stats.oldest_ingested)}` : 'No ingested logs saved'}
                </Text>
              </Paper>
            </SimpleGrid>
          ) : (
            <Text size="xs" c="dimmed">
              Live storage stats are not reported by this node yet.
            </Text>
          )}

          {pruneResult && (
            <Alert
              color={pruneResult.compact_error ? 'orange' : 'teal'}
              variant="light"
              withCloseButton
              onClose={() => setPruneResult(null)}
              title={pruneResult.compact_error ? 'Logs pruned (disk compaction incomplete)' : 'Logs pruned'}
            >
              <Stack gap={4}>
                <Text size="xs">
                  Removed <Text span fw={600}>{pruneResult.deleted_events.toLocaleString()}</Text> event
                  {pruneResult.deleted_events === 1 ? '' : 's'}
                  {pruneResult.deleted_counts > 0
                    ? ` and ${pruneResult.deleted_counts.toLocaleString()} per-minute total row${pruneResult.deleted_counts === 1 ? '' : 's'}`
                    : ''}
                  .
                  {pruneResult.bytes_before !== undefined && pruneResult.bytes_after !== undefined
                    ? ` File size: ${formatBytes(pruneResult.bytes_before)} -> ${formatBytes(pruneResult.bytes_after)}.`
                    : ''}
                </Text>
                {pruneResult.compact_error && (
                  <Text size="xs">
                    Deleted rows are already removed, but compacting the file did not finish: {pruneResult.compact_error}
                  </Text>
                )}
              </Stack>
            </Alert>
          )}
        </Stack>
      </Card>

      <Card withBorder padding="md">
        <Group justify="space-between" align="flex-start" wrap="wrap" gap="sm">
          <div>
            <Text fw={600}>Request details</Text>
            <Text size="xs" c="dimmed">
              Show which page and which client each event was for: the method and path (for example <Code>GET /checkout</Code>), the
              User-Agent, the page that linked to it (the referrer), the server name asked for, the first browser language, the HTTP
              version, the browser's fetch hints, MCP method and tool names, request and response sizes, status, content type and
              response time. The query string (everything after <Code>?</Code>), cookies, passwords and page contents are never kept.
              Off by default because these can contain names or other identifiers. Applies immediately on Save &amp; Apply.
            </Text>
          </div>
          <Switch
            label="Record request details (path, User-Agent, referrer and more)"
            checked={Boolean(draft.events?.record_requests)}
            onChange={(e) => {
              const v = e.currentTarget.checked;
              onChange((c) => {
                if (!c.events) c.events = {};
                c.events.record_requests = v;
              });
            }}
          />
        </Group>
      </Card>

      {isPersistent && (
        <Card withBorder padding="md">
          <Stack gap="md">
            <Group justify="space-between" align="flex-start" wrap="wrap" gap="sm">
              <div>
                <Text fw={600}>Ingested logs (router &amp; external)</Text>
                <Text size="xs" c="dimmed">
                  Control saving and rotation for router firewall drops and any other events sent to <Code>POST /api/v1/events</Code>.
                  Applies immediately on Save &amp; Apply.
                </Text>
              </div>
              <Switch
                label={
                  <FieldLabel
                    label="Save ingested logs"
                    tip="Turn off to stop writing router drops and externally sent events to disk. Live view, spike alerts, and automatic IP bans keep working."
                  />
                }
                checked={ingestedEnabled}
                onChange={(e) => {
                  const v = e.currentTarget.checked;
                  updateIngested((ing) => {
                    ing.enabled = v;
                  });
                }}
              />
            </Group>

            {isClickHouse ? (
              <Alert color="blue" variant="light" icon={<IconInfoCircle size={16} />} py="xs">
                <Text size="xs">
                  ClickHouse manages row expiry through its table TTL. Separate ingested retention limits are not used on ClickHouse, though
                  turning <Text span fw={600}>Save ingested logs</Text> off stops writing new ingested events.
                </Text>
              </Alert>
            ) : (
              <>
                <SimpleGrid cols={{ base: 1, sm: isFileOrSQLite ? 2 : 1 }} spacing="md">
                  <TextInput
                    label={
                      <FieldLabel
                        label="Keep ingested logs for"
                        tip="Separate retention window for router drops and ingested logs (1h to 8760h). Leave blank to share the website history duration."
                      />
                    }
                    placeholder="Share website setting"
                    description="Leave blank to share website retention, or set e.g. 24h"
                    value={ingestedKeep}
                    onChange={(e) => {
                      const v = e.currentTarget.value;
                      updateIngested((ing) => {
                        if (v.trim() === '') delete ing.keep;
                        else ing.keep = v;
                      });
                    }}
                  />

                  {isFileOrSQLite && (
                    <NumberInput
                      label={
                        <FieldLabel
                          label="Max saved ingested events"
                          tip="Separate row cap for ingested logs (100 to 1,000,000) so router scan floods can never push website events out of history. Leave blank to share the website cap."
                        />
                      }
                      min={100}
                      max={1000000}
                      step={5000}
                      placeholder="Share website cap"
                      description="Leave blank to share website cap (50,000 suggested)"
                      value={ingestedMaxEvents}
                      onChange={(val) => {
                        updateIngested((ing) => {
                          if (val === '' || val === null || val === undefined) {
                            delete ing.max_events;
                          } else {
                            const n = typeof val === 'number' ? val : Number(val);
                            if (!Number.isNaN(n) && n > 0) ing.max_events = Math.round(n);
                          }
                        });
                      }}
                    />
                  )}
                </SimpleGrid>

                {!ingestedKeep && (!isFileOrSQLite || ingestedMaxEvents === '') && (
                  <Group justify="space-between" align="center" wrap="wrap" gap="xs">
                    <Text size="xs" c="dimmed">
                      Currently sharing the website history limits so upgrading never deletes existing logs unexpectedly.
                    </Text>
                    <Button
                      size="xs"
                      variant="light"
                      onClick={() =>
                        updateIngested((ing) => {
                          ing.keep = '24h';
                          if (isFileOrSQLite) ing.max_events = 50000;
                        })
                      }
                    >
                      {isFileOrSQLite ? 'Use recommended (24h / 50,000)' : 'Use recommended (24h)'}
                    </Button>
                  </Group>
                )}
              </>
            )}
          </Stack>
        </Card>
      )}

      <Card withBorder padding="md">
        <Stack gap="md">
          <Group justify="space-between" align="flex-start" wrap="wrap" gap="sm">
            <div>
              <Text fw={600}>Storage backend</Text>
              <Text size="xs" c="dimmed">
                Choose where Aegis keeps past events and per-minute timeline counts across restarts.
              </Text>
            </div>
            <Badge size="sm" variant="light" color={isPersistent ? 'teal' : 'gray'}>
              {historyBackendLabel(backend)}
            </Badge>
          </Group>

          <Alert color="blue" variant="light" icon={<IconInfoCircle size={16} />} py="xs">
            <Text size="xs">
              Backend, file path, and website retention changes are saved to <Code>aegis.yaml</Code> and take effect after restarting Aegis.
              Ingested log settings above apply immediately on Save &amp; Apply.
            </Text>
          </Alert>

          <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="md">
            <Select
              label={
                <FieldLabel
                  label="History backend"
                  tip="memory keeps only the live ring buffer. file and sqlite write to a local file. postgres, mysql, and clickhouse store history in an external SQL database."
                />
              }
              description="Takes effect after restarting Aegis"
              data={BACKEND_OPTIONS}
              value={backend}
              allowDeselect={false}
              onChange={(val) => {
                if (!val) return;
                const nextBackend = val as EventHistoryBackend;
                updateHistory((h) => {
                  h.backend = nextBackend;
                  if (nextBackend !== 'memory' && !h.keep) {
                    h.keep = '168h';
                  }
                  if ((nextBackend === 'file' || nextBackend === 'sqlite') && !h.max_events) {
                    h.max_events = 100000;
                  }
                  if (nextBackend === 'clickhouse') {
                    // ClickHouse keeps every event and rejects separate ingested keep/max_events.
                    h.record = { kinds: CANONICAL_EVENT_KINDS.filter((k) => k !== 'request.allowed') };
                    if (h.ingested) {
                      delete h.ingested.keep;
                      delete h.ingested.max_events;
                    }
                  } else if (nextBackend === 'postgres' || nextBackend === 'mysql') {
                    if (h.ingested) delete h.ingested.max_events;
                  }
                });
              }}
            />

            {isDB && (
              <TextInput
                label={
                  <FieldLabel
                    label="Table prefix"
                    tip="Prefix for tables Aegis creates in the SQL database (default aegis_), so multiple installs can share one database."
                  />
                }
                description={SERVER_ONLY_HINT}
                placeholder="aegis_"
                value={history.table_prefix ?? ''}
                disabled
                rightSection={<IconLock size={14} />}
              />
            )}
          </SimpleGrid>

          {isFileOrSQLite && (
            <TextInput
              label={
                <FieldLabel
                  label="Database file path"
                  tip={
                    backend === 'sqlite'
                      ? 'Local SQLite file path on the Aegis server (default /var/lib/aegis/events.sqlite).'
                      : 'Local bbolt file path on the Aegis server (default /var/lib/aegis/events.db).'
                  }
                />
              }
              description={SERVER_ONLY_HINT}
              placeholder={backend === 'sqlite' ? '/var/lib/aegis/events.sqlite' : '/var/lib/aegis/events.db'}
              value={history.path ?? ''}
              disabled
              rightSection={<IconLock size={14} />}
            />
          )}

          {isServerDB && (
            <Stack gap="sm">
              <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="md">
                <TextInput
                  label={
                    <FieldLabel
                      label="Connection string env var"
                      tip="Environment variable name holding the database DSN (events.history.dsn_env). Mutually exclusive with dsn_file."
                    />
                  }
                  description={SERVER_ONLY_HINT}
                  placeholder="(not set)"
                  value={history.dsn_env ? 'Set' : ''}
                  disabled
                  rightSection={<IconLock size={14} />}
                />
                <TextInput
                  label={
                    <FieldLabel
                      label="Connection string file"
                      tip="Path to a 0600 file holding the database DSN (events.history.dsn_file). Mutually exclusive with dsn_env."
                    />
                  }
                  description={SERVER_ONLY_HINT}
                  placeholder="(not set)"
                  value={history.dsn_file ? 'Set' : ''}
                  disabled
                  rightSection={<IconLock size={14} />}
                />
              </SimpleGrid>

              {!hasServerDSN && (
                <Alert color="yellow" variant="light" py="xs">
                  <Text size="xs">
                    Set <Code>events.history.dsn_env</Code> or <Code>events.history.dsn_file</Code> in <Code>aegis.yaml</Code> on the
                    server before saving <Code>backend: {backend}</Code>. Connection strings cannot be edited from the console.
                  </Text>
                </Alert>
              )}
            </Stack>
          )}
        </Stack>
      </Card>

      {isPersistent && (
        <Card withBorder padding="md">
          <Stack gap="md">
            <div>
              <Text fw={600}>Website retention &amp; recording</Text>
              <Text size="xs" c="dimmed">
                {isClickHouse
                  ? 'ClickHouse stores every website event and computes timeline counts from them directly.'
                  : 'Control how long website events are kept and how many allowed visits are stored one by one. Per-minute timeline counts are always exact.'}
              </Text>
            </div>

            <SimpleGrid cols={{ base: 1, sm: isClickHouse ? 1 : isFileOrSQLite ? 3 : 2 }} spacing="md">
              <TextInput
                label={
                  <FieldLabel
                    label="Keep duration"
                    tip={
                      backend === 'postgres'
                        ? 'How long Aegis keeps events and counts (1h to 8760h, default 168h). Postgres also accepts 0s to let the database manage retention (for example TimescaleDB).'
                        : isClickHouse
                          ? "How long ClickHouse keeps events via table TTL (1h to 8760h, default 168h). Use 0s to leave ClickHouse's table TTL to you."
                          : 'How long Aegis keeps events and counts (1h to 8760h, default 168h).'
                    }
                  />
                }
                placeholder="168h"
                description={
                  backend === 'postgres'
                    ? 'Use 0s to let Postgres / TimescaleDB prune'
                    : isClickHouse
                      ? "0s leaves ClickHouse's table TTL to you"
                      : 'Between 1h and 8760h (1 year)'
                }
                value={history.keep ?? '168h'}
                onChange={(e) => {
                  const v = e.currentTarget.value;
                  updateHistory((h) => {
                    h.keep = v;
                  });
                }}
              />

              {isFileOrSQLite && (
                <NumberInput
                  label={
                    <FieldLabel
                      label="Max stored website events"
                      tip="Upper cap on individual website events for local file and SQLite backends (oldest rows are pruned first)."
                    />
                  }
                  min={1000}
                  max={10000000}
                  step={10000}
                  description="1,000 to 10,000,000 events"
                  value={history.max_events ?? 100000}
                  onChange={(val) => {
                    const n = typeof val === 'number' ? val : 100000;
                    updateHistory((h) => {
                      h.max_events = n;
                    });
                  }}
                />
              )}

              {!isClickHouse && (
                <NumberInput
                  label={
                    <FieldLabel
                      label="Allowed visits sample (%)"
                      tip="Percentage of normal allowed visits stored as individual rows (0 to 100). Leave blank to use the backend default: 1% for file, 100% for databases."
                    />
                  }
                  min={0}
                  max={100}
                  allowDecimal={false}
                  placeholder="default (1% file / 100% database)"
                  description={
                    samplePctValue === ''
                      ? `Using backend default (${effectiveSamplePct}% for ${historyBackendLabel(backend)})`
                      : `Recording ${effectiveSamplePct}% of allowed visits (clear to use default)`
                  }
                  value={samplePctValue}
                  onChange={(val) => {
                    updateHistory((h) => {
                      if (!h.record) h.record = {};
                      if (val === '' || val === null || val === undefined) {
                        delete h.record.allowed_sample_percent;
                      } else {
                        const n = typeof val === 'number' ? val : Number(val);
                        if (!Number.isNaN(n)) {
                          h.record.allowed_sample_percent = Math.max(0, Math.min(100, Math.round(n)));
                        }
                      }
                    });
                  }}
                />
              )}
            </SimpleGrid>

            {isClickHouse ? (
              <Alert color="blue" variant="light" icon={<IconInfoCircle size={16} />} py="xs">
                <Text size="xs">
                  ClickHouse keeps every website event (100% of all kinds, with no separate counts table) and computes per-minute timeline counts
                  directly from the events table. Sampling and event-kind filters are not used with ClickHouse.
                </Text>
              </Alert>
            ) : (
              <>
                <Divider />

                <MultiSelect
                  label={
                    <FieldLabel
                      label="Website event kinds always recorded"
                      tip="Every website event of these kinds is stored individually. Router and external ingested logs are configured in the Ingested logs card above."
                    />
                  }
                  data={WEB_EVENT_KINDS.map((k) => ({ value: k, label: k }))}
                  value={webRecordKinds}
                  searchable
                  onChange={(kinds) => {
                    updateHistory((h) => {
                      if (!h.record) h.record = {};
                      h.record.kinds = kinds;
                      if (h.ingested?.enabled === undefined) {
                        h.ingested = { ...(h.ingested ?? {}), enabled: ingestedEnabled };
                      }
                    });
                  }}
                />
              </>
            )}
          </Stack>
        </Card>
      )}

      {outputs.length > 0 && (
        <Card withBorder padding="md">
          <Stack gap="md">
            <div>
              <Text fw={600}>Rotating log file outputs</Text>
              <Text size="xs" c="dimmed">
                JSON-lines outputs configured in <Code>aegis.yaml</Code>. File paths are locked on the server; scope and rotation limits can be
                adjusted here (restarting Aegis applies output changes).
              </Text>
            </div>

            <Stack gap="sm">
              {outputs.map((o, idx) => (
                <Paper key={`${o.type}-${o.path ?? idx}`} withBorder p="sm" radius="md">
                  <Stack gap="sm">
                    <Group justify="space-between" align="center" wrap="wrap" gap="xs">
                      <Group gap="xs">
                        <Badge size="xs" variant="light">
                          {o.type}
                        </Badge>
                        {o.type === 'file' ? (
                          <Code>{o.path}</Code>
                        ) : (
                          <Text size="xs" c="dimmed">
                            Standard output stream
                          </Text>
                        )}
                      </Group>
                      {o.type === 'file' && (
                        <Badge size="xs" variant="outline" color="gray" leftSection={<IconLock size={11} />}>
                          Path server-locked
                        </Badge>
                      )}
                    </Group>

                    <SimpleGrid cols={{ base: 1, sm: o.type === 'file' ? 5 : 1 }} spacing="sm">
                      <Select
                        label={<FieldLabel label="Scope" tip="Choose whether this output writes all events, only website events, or only ingested logs." />}
                        data={OUTPUT_SCOPE_OPTIONS}
                        value={o.scope || 'all'}
                        allowDeselect={false}
                        onChange={(v) => {
                          if (!v) return;
                          updateOutput(idx, (out) => {
                            out.scope = v as EventOutputScope;
                          });
                        }}
                      />
                      {o.type === 'file' && (
                        <>
                          <NumberInput
                            label={<FieldLabel label="Max size (MB)" tip="Rotate file once it reaches this size (1 to 10,240 MB; default 100)." />}
                            min={1}
                            max={10240}
                            placeholder="100"
                            value={o.max_size_mb || ''}
                            onChange={(val) => {
                              updateOutput(idx, (out) => {
                                if (val === '' || val === null || val === undefined) delete out.max_size_mb;
                                else if (typeof val === 'number') out.max_size_mb = Math.round(val);
                              });
                            }}
                          />
                          <NumberInput
                            label={<FieldLabel label="Rotated files" tip="Number of older rotated files to keep (1 to 100; default 5)." />}
                            min={1}
                            max={100}
                            placeholder="5"
                            value={o.max_files || ''}
                            onChange={(val) => {
                              updateOutput(idx, (out) => {
                                if (val === '' || val === null || val === undefined) delete out.max_files;
                                else if (typeof val === 'number') out.max_files = Math.round(val);
                              });
                            }}
                          />
                          <NumberInput
                            label={<FieldLabel label="Max age (days)" tip="Delete rotated files older than this many days (0 = no age limit)." />}
                            min={0}
                            max={3650}
                            placeholder="0"
                            value={o.max_age_days ?? ''}
                            onChange={(val) => {
                              updateOutput(idx, (out) => {
                                if (val === '' || val === null || val === undefined) delete out.max_age_days;
                                else if (typeof val === 'number') out.max_age_days = Math.round(val);
                              });
                            }}
                          />
                          <Select
                            label={<FieldLabel label="Compression" tip="Compress rotated files automatically with gzip or zstd." />}
                            data={[
                              { value: 'none', label: 'None' },
                              { value: 'gzip', label: 'gzip' },
                              { value: 'zstd', label: 'zstd' },
                            ]}
                            value={o.compression || 'none'}
                            allowDeselect={false}
                            onChange={(v) => {
                              if (!v) return;
                              updateOutput(idx, (out) => {
                                out.compression = v as 'none' | 'gzip' | 'zstd';
                              });
                            }}
                          />
                        </>
                      )}
                    </SimpleGrid>
                  </Stack>
                </Paper>
              ))}
            </Stack>
          </Stack>
        </Card>
      )}

      <Modal opened={pruneOpen} onClose={closePrune} title="Prune saved logs" size="md">
        <Stack gap="sm">
          <Text size="xs" c="dimmed">
            Permanently remove matching events from history and the live buffer. Active bans and settings are never affected.
          </Text>

          {pruneErr && (
            <Alert color="red" variant="light">
              <Text size="xs">{pruneErr}</Text>
            </Alert>
          )}

          <Select
            label="What to delete"
            data={[
              { value: 'ingested', label: 'Ingested logs only (router & external)' },
              { value: 'all', label: 'All saved events (website + ingested)' },
            ]}
            value={pruneScope}
            allowDeselect={false}
            onChange={(v) => v && setPruneScope(v as 'ingested' | 'all')}
          />

          <Select
            label="Age filter"
            data={PRUNE_AGE_OPTIONS}
            value={pruneOlderThan}
            allowDeselect={false}
            onChange={(v) => setPruneOlderThan(v ?? '')}
          />

          <Checkbox
            label="Also remove per-minute chart totals"
            description="Leave unchecked to keep timeline charts accurate after deleting raw log rows."
            checked={pruneCounts}
            onChange={(e) => setPruneCounts(e.currentTarget.checked)}
          />

          {liveFileOrSQLite && (
            <Checkbox
              label="Reclaim freed disk space now"
              description="Compacts the local database file so deleted space returns to the drive."
              checked={pruneCompact}
              onChange={(e) => setPruneCompact(e.currentTarget.checked)}
            />
          )}

          <Group justify="flex-end" mt="sm">
            <Button variant="default" onClick={closePrune} disabled={pruning}>
              Cancel
            </Button>
            <Button color="red" loading={pruning} leftSection={<IconTrash size={14} />} onClick={() => void runPrune()}>
              Prune now
            </Button>
          </Group>
        </Stack>
      </Modal>
    </Stack>
  );
}
