import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Alert,
  Badge,
  Button,
  Card,
  Code,
  CopyButton,
  Divider,
  Group,
  Loader,
  Paper,
  Stack,
  Switch,
  Table,
  Tabs,
  Text,
  TextInput,
  Tooltip,
} from '@mantine/core';
import { notifications } from '@mantine/notifications';
import {
  IconAlertTriangle,
  IconCheck,
  IconCopy,
  IconDownload,
  IconRefresh,
  IconSearch,
  IconTrash,
} from '@tabler/icons-react';
import { CloudflareExport, api, formatAge } from '../api/client';
import { FieldLabel } from './FieldLabel';

const DEFAULT_LIST_NAME = 'aegis_blocklist';
const LIST_NAME_RE = /^[a-z0-9_]{1,50}$/;
const STORAGE_PREFIX = 'aegis.cf_export.baseline.v1:';

interface ExportBaseline {
  saved_at: string;
  list_name: string;
  ips: string[];
  asns: number[];
}

function loadBaseline(listName: string): ExportBaseline | null {
  try {
    const raw = window.localStorage.getItem(STORAGE_PREFIX + listName);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<ExportBaseline>;
    if (!parsed || !Array.isArray(parsed.ips)) return null;
    return {
      saved_at: typeof parsed.saved_at === 'string' ? parsed.saved_at : '',
      list_name: typeof parsed.list_name === 'string' ? parsed.list_name : listName,
      ips: parsed.ips.filter((x): x is string => typeof x === 'string'),
      asns: Array.isArray(parsed.asns) ? parsed.asns.filter((x): x is number => typeof x === 'number') : [],
    };
  } catch {
    return null;
  }
}

function saveBaseline(listName: string, ex: CloudflareExport): ExportBaseline {
  const baseline: ExportBaseline = {
    saved_at: new Date().toISOString(),
    list_name: ex.list_name,
    ips: ex.items.map((it) => it.ip),
    asns: ex.asns ?? [],
  };
  try {
    window.localStorage.setItem(STORAGE_PREFIX + listName, JSON.stringify(baseline));
  } catch {
    // Ignore storage quota or private-mode errors
  }
  return baseline;
}

function clearBaseline(listName: string): void {
  try {
    window.localStorage.removeItem(STORAGE_PREFIX + listName);
  } catch {
    // Ignore storage errors
  }
}

export function CloudflareExportPanel() {
  const [listNameInput, setListNameInput] = useState(DEFAULT_LIST_NAME);
  const [appliedListName, setAppliedListName] = useState(DEFAULT_LIST_NAME);
  const [manualOnly, setManualOnly] = useState(false);

  const [data, setData] = useState<CloudflareExport | null>(null);
  const [loading, setLoading] = useState(false);
  const [downloading, setDownloading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [subTab, setSubTab] = useState<string>('changes');
  const [itemSearch, setItemSearch] = useState('');
  const [baseline, setBaseline] = useState<ExportBaseline | null>(() => loadBaseline(DEFAULT_LIST_NAME));

  const trimmedListName = listNameInput.trim() || DEFAULT_LIST_NAME;
  const listNameValid = LIST_NAME_RE.test(trimmedListName);

  const fetchExport = useCallback(
    async (targetList: string, onlyManual: boolean, signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      try {
        const res = await api.getCloudflareExport({ listName: targetList, manualOnly: onlyManual }, signal);
        if (signal?.aborted) return;
        setData(res);
        setAppliedListName(res.list_name || targetList);
        setBaseline(loadBaseline(res.list_name || targetList));
      } catch (err) {
        if (signal?.aborted || (err instanceof DOMException && err.name === 'AbortError')) return;
        setError(err instanceof Error ? err.message : 'Failed to build Cloudflare export');
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [],
  );

  useEffect(() => {
    const controller = new AbortController();
    void fetchExport(appliedListName, manualOnly, controller.signal);
    return () => controller.abort();
  }, [appliedListName, manualOnly, fetchExport]);

  const handleRefresh = () => {
    if (!listNameValid) return;
    if (trimmedListName !== appliedListName) {
      setAppliedListName(trimmedListName);
    } else {
      void fetchExport(trimmedListName, manualOnly);
    }
  };

  const handleMarkApplied = (quiet = false) => {
    if (!data) return;
    const saved = saveBaseline(data.list_name, data);
    setBaseline(saved);
    if (!quiet) {
      notifications.show({
        color: 'teal',
        title: 'Baseline updated',
        message: `Saved ${saved.ips.length} item(s) for ${saved.list_name}. Future exports will diff against this snapshot.`,
      });
    }
  };

  const handleDownloadCSV = async () => {
    if (!listNameValid) return;
    setDownloading(true);
    try {
      const { blob, filename } = await api.getCloudflareExportCSV({ listName: trimmedListName, manualOnly });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      if (data && !baseline) {
        handleMarkApplied(true);
        notifications.show({
          color: 'teal',
          title: 'CSV downloaded',
          message: `Saved ${filename} and recorded your initial baseline for future diffs.`,
        });
      }
    } catch (err) {
      notifications.show({
        color: 'red',
        title: 'CSV download failed',
        message: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setDownloading(false);
    }
  };

  const diff = useMemo(() => {
    if (!data || !baseline) return null;
    const prevIPs = new Set(baseline.ips);
    const nextIPs = new Set(data.items.map((it) => it.ip));
    const addedIPs = data.items.filter((it) => !prevIPs.has(it.ip));
    const removedIPs = baseline.ips.filter((ip) => !nextIPs.has(ip));

    const prevASNs = new Set(baseline.asns);
    const curASNs = data.asns ?? [];
    const nextASNs = new Set(curASNs);
    const addedASNs = curASNs.filter((a) => !prevASNs.has(a));
    const removedASNs = baseline.asns.filter((a) => !nextASNs.has(a));

    return { addedIPs, removedIPs, addedASNs, removedASNs };
  }, [data, baseline]);

  const itemsJSON = useMemo(() => (data ? JSON.stringify(data.items, null, 2) : '[]'), [data]);

  const filteredItems = useMemo(() => {
    if (!data) return [];
    const q = itemSearch.trim().toLowerCase();
    if (!q) return data.items;
    return data.items.filter(
      (it) => it.ip.toLowerCase().includes(q) || (it.comment ?? '').toLowerCase().includes(q),
    );
  }, [data, itemSearch]);

  const skipped = data?.skipped ?? [];
  const rules = data?.rules ?? [];
  const changeCount = diff
    ? diff.addedIPs.length + diff.removedIPs.length + diff.addedASNs.length + diff.removedASNs.length
    : 0;

  return (
    <Card withBorder padding="md">
      <Stack gap="md">
        <Group justify="space-between" align="flex-start" wrap="wrap" gap="sm">
          <div>
            <Group gap="xs">
              <Text fw={600}>Export for Cloudflare</Text>
              <Badge size="xs" variant="light" color="indigo">
                You review &amp; apply
              </Badge>
            </Group>
            <Text size="xs" c="dimmed">
              Prepares active bans in Cloudflare&apos;s IP list CSV and JSON formats plus custom rule expressions. Aegis never sends anything to Cloudflare.
            </Text>
          </div>
          <Button
            size="xs"
            variant="light"
            loading={loading}
            disabled={!listNameValid}
            leftSection={<IconRefresh size={14} />}
            onClick={handleRefresh}
          >
            Refresh export
          </Button>
        </Group>

        <Group gap="md" align="flex-end" wrap="wrap">
          <TextInput
            label={
              <FieldLabel
                label="Cloudflare list name"
                tip="Account IP list name used in the suggested rule expression (lowercase letters, digits, and underscores; 1-50 chars)."
              />
            }
            size="xs"
            w={240}
            value={listNameInput}
            error={listNameValid ? undefined : 'Use 1-50 lowercase letters, digits, or underscores'}
            onChange={(e) => setListNameInput(e.currentTarget.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && listNameValid) handleRefresh();
            }}
          />
          <Switch
            label={
              <FieldLabel
                label="Manual bans only"
                tip="Include only bans added by an operator, leaving out automatic behavior bans."
              />
            }
            checked={manualOnly}
            onChange={(e) => setManualOnly(e.currentTarget.checked)}
            mb={4}
          />
        </Group>

        {error && (
          <Alert color="red" variant="light" title="Could not prepare export">
            <Text size="xs">{error}</Text>
          </Alert>
        )}

        {loading && !data ? (
          <Group gap="xs" py="sm">
            <Loader size="xs" />
            <Text size="xs" c="dimmed">
              Building export from active bans...
            </Text>
          </Group>
        ) : (
          data && (
            <Stack gap="md">
              {data.truncated > 0 && (
                <Alert color="yellow" variant="light" icon={<IconAlertTriangle size={16} />} title="Export hit Cloudflare's 10,000-item list cap">
                  <Text size="xs">
                    {data.truncated.toLocaleString()} ban(s) were left out to stay within Cloudflare&apos;s 10,000-item Free plan list limit. Manual
                    operator bans and the newest bans are kept first.
                  </Text>
                </Alert>
              )}

              <Paper withBorder p="sm" radius="md">
                <Group justify="space-between" align="center" wrap="wrap" gap="sm">
                  <Group gap="xs" wrap="wrap">
                    <Badge size="sm" variant="light" color="teal">
                      {data.items.length} IP / range item(s)
                    </Badge>
                    {(data.asns?.length ?? 0) > 0 && (
                      <Badge size="sm" variant="light" color="orange">
                        {data.asns!.length} ASN(s)
                      </Badge>
                    )}
                    {skipped.length > 0 && (
                      <Badge size="sm" variant="light" color="gray">
                        {skipped.length} skipped
                      </Badge>
                    )}
                    {data.truncated > 0 && (
                      <Badge size="sm" variant="light" color="red">
                        {data.truncated} truncated
                      </Badge>
                    )}
                    <Text size="xs" c="dimmed">
                      Generated {formatAge(data.generated_at)}
                    </Text>
                  </Group>

                  <Group gap="xs" wrap="wrap">
                    <Button
                      size="xs"
                      leftSection={<IconDownload size={14} />}
                      loading={downloading}
                      disabled={!listNameValid}
                      onClick={() => void handleDownloadCSV()}
                    >
                      Download CSV
                    </Button>
                    <CopyButton value={itemsJSON}>
                      {({ copied, copy }) => (
                        <Button
                          size="xs"
                          variant="light"
                          color={copied ? 'teal' : undefined}
                          leftSection={copied ? <IconCheck size={14} /> : <IconCopy size={14} />}
                          onClick={() => {
                            copy();
                            if (!baseline) {
                              handleMarkApplied(true);
                              notifications.show({
                                color: 'teal',
                                title: 'JSON copied',
                                message: 'Copied list items JSON and recorded your initial baseline for future diffs.',
                              });
                            }
                          }}
                        >
                          {copied ? 'Copied JSON' : 'Copy items JSON'}
                        </Button>
                      )}
                    </CopyButton>
                    <Tooltip
                      label="Save this export in browser storage after you apply it in Cloudflare so future exports show what was added or removed."
                      multiline
                      w={280}
                      withArrow
                    >
                      <Button size="xs" variant="default" leftSection={<IconCheck size={14} />} onClick={() => handleMarkApplied(false)}>
                        Mark as applied
                      </Button>
                    </Tooltip>
                  </Group>
                </Group>
              </Paper>

              <Tabs value={subTab} onChange={(v) => v && setSubTab(v)}>
                <Tabs.List mb="sm">
                  <Tabs.Tab value="changes">
                    <Group gap={6} wrap="nowrap">
                      <span>Changes</span>
                      {diff && (
                        <Badge size="xs" variant="light" color={changeCount > 0 ? 'orange' : 'teal'}>
                          {changeCount === 0 ? 'In sync' : `${changeCount}`}
                        </Badge>
                      )}
                    </Group>
                  </Tabs.Tab>
                  <Tabs.Tab value="rules">
                    <Group gap={6} wrap="nowrap">
                      <span>Rules to paste</span>
                      <Badge size="xs" variant="light" color="indigo">
                        {rules.length}
                      </Badge>
                    </Group>
                  </Tabs.Tab>
                  <Tabs.Tab value="items">
                    <Group gap={6} wrap="nowrap">
                      <span>Items</span>
                      <Badge size="xs" variant="light" color="gray">
                        {data.items.length}
                      </Badge>
                    </Group>
                  </Tabs.Tab>
                  <Tabs.Tab value="skipped">
                    <Group gap={6} wrap="nowrap">
                      <span>Skipped</span>
                      <Badge size="xs" variant="light" color={skipped.length > 0 ? 'yellow' : 'gray'}>
                        {skipped.length}
                      </Badge>
                    </Group>
                  </Tabs.Tab>
                </Tabs.List>

                <Tabs.Panel value="changes">
                  {!diff || !baseline ? (
                    <Paper withBorder p="sm" radius="md">
                      <Stack gap="xs">
                        <Text size="xs" c="dimmed">
                          No previous export is saved in this browser for <Code>{data.list_name}</Code> yet. Cloudflare&apos;s Upload CSV only adds
                          new entries and never expires ended bans, so saving a baseline lets you see exactly which IPs to remove next time.
                        </Text>
                        <Group gap="xs">
                          <Button size="xs" variant="light" onClick={() => handleMarkApplied(false)}>
                            Save current export as baseline
                          </Button>
                        </Group>
                      </Stack>
                    </Paper>
                  ) : (
                    <Stack gap="sm">
                      <Group justify="space-between" align="center" wrap="wrap" gap="xs">
                        <Text size="xs" c="dimmed">
                          Comparing against your last applied baseline for <Code>{baseline.list_name}</Code> (saved{' '}
                          {baseline.saved_at ? formatAge(baseline.saved_at) : 'previously'}, {baseline.ips.length} items).
                        </Text>
                        <Button
                          size="compact-xs"
                          variant="subtle"
                          color="gray"
                          leftSection={<IconTrash size={12} />}
                          onClick={() => {
                            clearBaseline(baseline.list_name);
                            setBaseline(null);
                          }}
                        >
                          Clear baseline
                        </Button>
                      </Group>

                      {changeCount === 0 ? (
                        <Alert color="teal" variant="light" py="xs">
                          <Text size="xs">No changes since your last applied export.</Text>
                        </Alert>
                      ) : (
                        <Stack gap="sm">
                          {diff.addedIPs.length > 0 && (
                            <Paper withBorder p="sm" radius="md">
                              <Stack gap="xs">
                                <Group justify="space-between" align="center">
                                  <Text size="xs" fw={600} c="teal">
                                    + Added ({diff.addedIPs.length})
                                  </Text>
                                  <Text size="xs" c="dimmed">
                                    Upload CSV adds these automatically
                                  </Text>
                                </Group>
                                <Group gap={6} wrap="wrap">
                                  {diff.addedIPs.slice(0, 40).map((it) => (
                                    <Badge key={it.ip} size="xs" variant="light" color="teal" tt="none">
                                      + {it.ip}
                                    </Badge>
                                  ))}
                                  {diff.addedIPs.length > 40 && (
                                    <Text size="xs" c="dimmed">
                                      +{diff.addedIPs.length - 40} more
                                    </Text>
                                  )}
                                </Group>
                              </Stack>
                            </Paper>
                          )}

                          {diff.removedIPs.length > 0 && (
                            <Paper withBorder p="sm" radius="md">
                              <Stack gap="xs">
                                <Group justify="space-between" align="center" wrap="wrap" gap="xs">
                                  <div>
                                    <Text size="xs" fw={600} c="red">
                                      - Removed ({diff.removedIPs.length})
                                    </Text>
                                    <Text size="xs" c="dimmed">
                                      Upload CSV does not delete ended bans. Remove these in Cloudflare, or replace the whole list via API PUT.
                                    </Text>
                                  </div>
                                  <CopyButton value={diff.removedIPs.join('\n')}>
                                    {({ copied, copy }) => (
                                      <Button
                                        size="compact-xs"
                                        variant="light"
                                        color={copied ? 'teal' : 'red'}
                                        leftSection={copied ? <IconCheck size={12} /> : <IconCopy size={12} />}
                                        onClick={copy}
                                      >
                                        {copied ? 'Copied' : 'Copy removed IPs'}
                                      </Button>
                                    )}
                                  </CopyButton>
                                </Group>
                                <Group gap={6} wrap="wrap">
                                  {diff.removedIPs.slice(0, 40).map((ip) => (
                                    <Badge key={ip} size="xs" variant="light" color="red" tt="none">
                                      - {ip}
                                    </Badge>
                                  ))}
                                  {diff.removedIPs.length > 40 && (
                                    <Text size="xs" c="dimmed">
                                      +{diff.removedIPs.length - 40} more
                                    </Text>
                                  )}
                                </Group>
                              </Stack>
                            </Paper>
                          )}

                          {(diff.addedASNs.length > 0 || diff.removedASNs.length > 0) && (
                            <Paper withBorder p="sm" radius="md">
                              <Stack gap="xs">
                                <Text size="xs" fw={600}>
                                  ASN rule changes (update the ASN custom rule expression)
                                </Text>
                                <Group gap={6} wrap="wrap">
                                  {diff.addedASNs.map((asn) => (
                                    <Badge key={`add-${asn}`} size="xs" variant="light" color="teal">
                                      + AS{asn}
                                    </Badge>
                                  ))}
                                  {diff.removedASNs.map((asn) => (
                                    <Badge key={`rem-${asn}`} size="xs" variant="light" color="red">
                                      - AS{asn}
                                    </Badge>
                                  ))}
                                </Group>
                              </Stack>
                            </Paper>
                          )}
                        </Stack>
                      )}
                    </Stack>
                  )}
                </Tabs.Panel>

                <Tabs.Panel value="rules">
                  <Stack gap="sm">
                    <Text size="xs" c="dimmed">
                      Create an account IP list named <Code>{data.list_name}</Code> (Configurations &gt; Lists, type IP), then add these Custom WAF
                      rules in each zone you want to protect. Suggested action is Managed Challenge so mistakes challenge rather than block.
                    </Text>
                    {rules.map((r, idx) => (
                      <Paper key={`${r.description}-${idx}`} withBorder p="sm" radius="md">
                        <Stack gap="xs">
                          <Group justify="space-between" align="center" wrap="wrap" gap="xs">
                            <Group gap="xs">
                              <Text size="sm" fw={600}>
                                {r.description}
                              </Text>
                              <Badge size="xs" variant="light" color="orange">
                                Action: {r.action}
                              </Badge>
                            </Group>
                            <CopyButton value={r.expression}>
                              {({ copied, copy }) => (
                                <Button
                                  size="compact-xs"
                                  variant="light"
                                  color={copied ? 'teal' : undefined}
                                  leftSection={copied ? <IconCheck size={12} /> : <IconCopy size={12} />}
                                  onClick={copy}
                                >
                                  {copied ? 'Copied' : 'Copy expression'}
                                </Button>
                              )}
                            </CopyButton>
                          </Group>
                          <Code block>{r.expression}</Code>
                        </Stack>
                      </Paper>
                    ))}
                  </Stack>
                </Tabs.Panel>

                <Tabs.Panel value="items">
                  <Stack gap="xs">
                    {data.items.length > 0 && (
                      <TextInput
                        size="xs"
                        placeholder="Filter exported IPs or comments..."
                        leftSection={<IconSearch size={14} />}
                        value={itemSearch}
                        onChange={(e) => setItemSearch(e.currentTarget.value)}
                        maw={320}
                      />
                    )}
                    {filteredItems.length === 0 ? (
                      <Text size="xs" c="dimmed">
                        {data.items.length === 0
                          ? 'No active IP or range bans to export.'
                          : 'No exported items match your search.'}
                      </Text>
                    ) : (
                      <>
                        <Table.ScrollContainer minWidth={520}>
                          <Table striped highlightOnHover verticalSpacing="xs">
                            <Table.Thead>
                              <Table.Tr>
                                <Table.Th w={220}>IP / CIDR</Table.Th>
                                <Table.Th>Comment</Table.Th>
                              </Table.Tr>
                            </Table.Thead>
                            <Table.Tbody>
                              {filteredItems.slice(0, 200).map((it) => (
                                <Table.Tr key={it.ip}>
                                  <Table.Td>
                                    <Code>{it.ip}</Code>
                                  </Table.Td>
                                  <Table.Td>
                                    <Text size="xs" c="dimmed">
                                      {it.comment || '-'}
                                    </Text>
                                  </Table.Td>
                                </Table.Tr>
                              ))}
                            </Table.Tbody>
                          </Table>
                        </Table.ScrollContainer>
                        {filteredItems.length > 200 && (
                          <Text size="xs" c="dimmed">
                            Showing first 200 of {filteredItems.length.toLocaleString()} items. Download CSV or copy JSON for the full list.
                          </Text>
                        )}
                      </>
                    )}
                  </Stack>
                </Tabs.Panel>

                <Tabs.Panel value="skipped">
                  {skipped.length === 0 ? (
                    <Text size="xs" c="dimmed">
                      No active bans were skipped by the safety guard rails.
                    </Text>
                  ) : (
                    <Table.ScrollContainer minWidth={520}>
                      <Table striped highlightOnHover verticalSpacing="xs">
                        <Table.Thead>
                          <Table.Tr>
                            <Table.Th w={240}>Ban key</Table.Th>
                            <Table.Th>Why it was left out</Table.Th>
                          </Table.Tr>
                        </Table.Thead>
                        <Table.Tbody>
                          {skipped.map((s, idx) => (
                            <Table.Tr key={`${s.key}-${idx}`}>
                              <Table.Td>
                                <Code>{s.key}</Code>
                              </Table.Td>
                              <Table.Td>
                                <Text size="xs" c="dimmed">
                                  {s.reason}
                                </Text>
                              </Table.Td>
                            </Table.Tr>
                          ))}
                        </Table.Tbody>
                      </Table>
                    </Table.ScrollContainer>
                  )}
                </Tabs.Panel>
              </Tabs>

              <Divider />
              <Text size="xs" c="dimmed">
                Tip: to replace the entire list from the CLI with your own separate <Code>Account Filter Lists: Edit</Code> token, run{' '}
                <Code>aegisctl --json export cloudflare | jq .items &gt; items.json</Code>.
              </Text>
            </Stack>
          )
        )}
      </Stack>
    </Card>
  );
}
