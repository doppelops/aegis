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
  MultiSelect,
  NumberInput,
  Paper,
  SimpleGrid,
  Stack,
  Switch,
  Table,
  Tabs,
  Text,
  TextInput,
  Tooltip,
} from '@mantine/core';
import { useDisclosure } from '@mantine/hooks';
import { notifications } from '@mantine/notifications';
import {
  IconBell,
  IconCheck,
  IconCloud,
  IconDatabase,
  IconEdit,
  IconInfoCircle,
  IconLock,
  IconPlugConnected,
  IconPlus,
  IconTrash,
  IconX,
} from '@tabler/icons-react';
import {
  IntegrationCheck,
  NodeStatus,
  api,
} from '../api/client';
import {
  AegisConfig,
  CloudflareZoneConfig,
  WebhookAlertConfig,
  historyBackendLabel,
  isPersistentHistoryBackend,
} from '../api/configTypes';
import { CloudflareExportPanel } from '../components/CloudflareExportPanel';
import { EventHistoryPanel } from '../components/EventHistoryPanel';
import { FieldLabel } from '../components/FieldLabel';
import {
  AlertWebhookModal,
  CloudflareConnectionCard,
} from '../components/IntegrationConnectionForms';
import { ConfigPageHeader } from '../components/PageHeader';

export type IntegrationsTab = 'cloudflare' | 'alerts' | 'history';

const ALERT_TRIGGER_OPTIONS = [
  { value: 'denial_spike', label: 'Denied & failed-challenge spikes' },
  { value: 'replay_spike', label: 'Token replay & mismatch spikes' },
  { value: 'firewall_spike', label: 'Router firewall drop spikes' },
];

interface Props {
  draft: AegisConfig | null;
  live?: AegisConfig | null;
  status: NodeStatus | null;
  dirty: boolean;
  canApply: boolean;
  canManageSecrets?: boolean;
  isAdmin?: boolean;
  saving: boolean;
  activeTab: IntegrationsTab;
  onTabChange: (tab: IntegrationsTab) => void;
  onChange: (updater: (c: AegisConfig) => void) => void;
  onSave: () => void;
  onValidate: () => void;
  onDiscard: () => void;
  onReloadConfig?: () => Promise<void>;
  onEventsPruned?: () => void;
}

function splitHosts(raw: string): string[] {
  return raw
    .split(/[\r\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function CheckResultBox({
  result,
  error,
  onClose,
}: {
  result: IntegrationCheck | null;
  error: string | null;
  onClose: () => void;
}) {
  if (error) {
    return (
      <Alert color="red" variant="light" withCloseButton onClose={onClose} title="Connection test failed">
        <Text size="xs">{error}</Text>
      </Alert>
    );
  }
  if (!result) return null;
  return (
    <Alert
      color={result.ok ? 'teal' : 'red'}
      variant="light"
      withCloseButton
      onClose={onClose}
      title={result.ok ? 'Connection test passed' : 'Connection test found issues'}
    >
      <Stack gap={6}>
        {result.steps.map((step, idx) => (
          <Group key={`${step.name}-${idx}`} gap="xs" wrap="nowrap" align="flex-start">
            {step.ok ? (
              <IconCheck size={14} color="var(--mantine-color-teal-5)" style={{ marginTop: 2, flexShrink: 0 }} />
            ) : (
              <IconX size={14} color="var(--mantine-color-red-5)" style={{ marginTop: 2, flexShrink: 0 }} />
            )}
            <Text size="xs">
              <Text span fw={600}>
                {step.name}
              </Text>
              {step.detail ? `: ${step.detail}` : ''}
            </Text>
          </Group>
        ))}
      </Stack>
    </Alert>
  );
}

export function IntegrationsPage({
  draft,
  live,
  status,
  dirty,
  canApply,
  canManageSecrets = false,
  isAdmin = true,
  saving,
  activeTab,
  onTabChange,
  onChange,
  onSave,
  onValidate,
  onDiscard,
  onReloadConfig,
  onEventsPruned,
}: Props) {
  const [testing, setTesting] = useState<'cloudflare' | null>(null);
  const [cfCheck, setCfCheck] = useState<IntegrationCheck | null>(null);
  const [cfCheckErr, setCfCheckErr] = useState<string | null>(null);

  // Alert webhook modal
  const [webhookModalOpen, { open: openWebhookModal, close: closeWebhookModal }] = useDisclosure(false);
  const [editingWebhook, setEditingWebhook] = useState<WebhookAlertConfig | null>(null);
  const [confirmDeleteWebhook, setConfirmDeleteWebhook] = useState<string | null>(null);
  const [deletingWebhook, setDeletingWebhook] = useState<string | null>(null);

  // Cloudflare zone editor modal
  const [zoneModalOpen, { open: openZoneModal, close: closeZoneModal }] = useDisclosure(false);
  const [editZoneIdx, setEditZoneIdx] = useState<number | null>(null);
  const [zName, setZName] = useState('');
  const [zID, setZID] = useState('');
  const [zHosts, setZHosts] = useState('');
  const [zoneErr, setZoneErr] = useState<string | null>(null);

  if (!draft) return <Text c="dimmed">Loading integrations...</Text>;

  const canManage = Boolean(canManageSecrets && isAdmin);
  const liveOrDraft = live ?? draft;

  const reloadLive = async () => {
    if (onReloadConfig) await onReloadConfig();
  };

  const handleDeleteWebhook = async (name: string) => {
    setDeletingWebhook(name);
    try {
      await api.deleteAlertWebhook(name);
      await reloadLive();
      notifications.show({ color: 'teal', title: 'Webhook removed', message: `Deleted webhook "${name}" and its stored secret.` });
    } catch (err) {
      notifications.show({ color: 'red', title: 'Delete failed', message: err instanceof Error ? err.message : 'Could not delete webhook.' });
    } finally {
      setDeletingWebhook(null);
    }
  };

  const cf = draft.cloudflare ?? { enabled: false };
  const cfZones = cf.zones ?? [];
  const alertsCfg = draft.alerts ?? { enabled: false, webhooks: [] };
  const webhooks = alertsCfg.webhooks ?? [];
  const cfLive = status?.integrations?.cloudflare;

  const cfMissingToken = Boolean(cfLive?.enabled && !cfLive.token_set);

  const runTest = async (name: 'cloudflare') => {
    setTesting(name);
    setCfCheck(null);
    setCfCheckErr(null);
    try {
      const res = await api.testIntegration(name);
      setCfCheck(res);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setCfCheckErr(msg);
    } finally {
      setTesting(null);
    }
  };

  const openAddZone = () => {
    setEditZoneIdx(null);
    setZName('');
    setZID('');
    setZHosts('');
    setZoneErr(null);
    openZoneModal();
  };

  const openEditZone = (idx: number) => {
    const z = cfZones[idx];
    setEditZoneIdx(idx);
    setZName(z.name ?? '');
    setZID(z.zone_id ?? '');
    setZHosts((z.hosts ?? []).join(', '));
    setZoneErr(null);
    openZoneModal();
  };

  const saveZone = (e: React.FormEvent) => {
    e.preventDefault();
    const name = zName.trim();
    const zoneId = zID.trim();
    if (!name || !zoneId) {
      setZoneErr('Zone domain name and Zone ID are required.');
      return;
    }
    const hosts = splitHosts(zHosts);
    const entry: CloudflareZoneConfig = { name, zone_id: zoneId };
    if (hosts.length > 0) entry.hosts = hosts;
    onChange((c) => {
      if (!c.cloudflare) c.cloudflare = { enabled: false };
      const list = [...(c.cloudflare.zones ?? [])];
      if (editZoneIdx === null) list.push(entry);
      else list[editZoneIdx] = entry;
      c.cloudflare.zones = list;
    });
    closeZoneModal();
  };

  return (
    <Stack gap="md">
      <ConfigPageHeader
        title="Integrations"
        description="Check live connection health, configure read-only Cloudflare settings and alert webhooks, and manage event history storage."
        dirty={dirty}
        canApply={canApply}
        canValidate={isAdmin}
        saving={saving}
        onValidate={onValidate}
        onSave={onSave}
        onDiscard={onDiscard}
      />

      <Tabs value={activeTab} onChange={(v) => v && onTabChange(v as IntegrationsTab)}>
        <Tabs.List mb="md">
          <Tabs.Tab value="cloudflare" leftSection={<IconCloud size={15} />}>
            <Group gap={6} wrap="nowrap">
              <span>Cloudflare</span>
              <Badge
                size="xs"
                variant="light"
                color={!cf.enabled ? 'gray' : cfMissingToken ? 'yellow' : 'teal'}
              >
                {!cf.enabled ? 'Off' : cfMissingToken ? 'No token' : 'Read-only'}
              </Badge>
            </Group>
          </Tabs.Tab>
          <Tabs.Tab value="alerts" leftSection={<IconBell size={15} />}>
            <Group gap={6} wrap="nowrap">
              <span>Alerts</span>
              <Badge
                size="xs"
                variant="light"
                color={!alertsCfg.enabled ? 'gray' : webhooks.length === 0 ? 'yellow' : 'teal'}
              >
                {!alertsCfg.enabled ? 'Off' : webhooks.length === 0 ? 'No hooks' : `${webhooks.length} hook${webhooks.length === 1 ? '' : 's'}`}
              </Badge>
            </Group>
          </Tabs.Tab>
          <Tabs.Tab value="history" leftSection={<IconDatabase size={15} />}>
            <Group gap={6} wrap="nowrap">
              <span>Event history</span>
              <Badge
                size="xs"
                variant="light"
                color={isPersistentHistoryBackend(draft.events?.history?.backend) ? 'teal' : 'gray'}
              >
                {historyBackendLabel(draft.events?.history?.backend)}
              </Badge>
            </Group>
          </Tabs.Tab>
        </Tabs.List>

        <Tabs.Panel value="cloudflare">
          <Stack gap="md">
            <Card withBorder padding="md">
              <Stack gap="md">
                <Group justify="space-between" align="center" wrap="wrap" gap="sm">
                  <div>
                    <Group gap="xs">
                      <Text fw={600}>Read-only status</Text>
                      <Badge size="xs" variant="light" color="indigo">
                        Read-only
                      </Badge>
                      {cfLive && (
                        <Badge
                          size="xs"
                          variant="light"
                          color={!cfLive.enabled ? 'gray' : cfLive.token_set ? 'teal' : 'yellow'}
                        >
                          {!cfLive.enabled ? 'Off' : cfLive.token_set ? 'Token loaded' : 'No token'}
                        </Badge>
                      )}
                    </Group>
                    <Text size="xs" c="dimmed">
                      Aegis only reads from Cloudflare (GET requests). It never edits DNS, tunnels, WAF rules, or IP lists.
                    </Text>
                  </div>
                  <Button
                    size="xs"
                    variant="light"
                    loading={testing === 'cloudflare'}
                    disabled={!isAdmin || testing !== null}
                    leftSection={<IconPlugConnected size={14} />}
                    onClick={() => void runTest('cloudflare')}
                  >
                    Test connection
                  </Button>
                </Group>

                {cfLive ? (
                  cfLive.enabled ? (
                    <Stack gap="sm">
                      {!cfLive.token_set && (
                        <Alert color="yellow" variant="light" py="xs">
                          <Text size="xs">
                            No Cloudflare API token is loaded. Set <Code>cloudflare.api_token_env</Code> or{' '}
                            <Code>cloudflare.api_token_file</Code> in <Code>aegis.yaml</Code> on the server with a read-only token (Zone Read).
                          </Text>
                        </Alert>
                      )}
                      {cfLive.zones && cfLive.zones.length > 0 ? (
                        <SimpleGrid cols={{ base: 1, md: 2 }} spacing="sm">
                          {cfLive.zones.map((z) => (
                            <Paper key={z.zone_id} withBorder p="sm" radius="md">
                              <Stack gap={4}>
                                <Group justify="space-between" align="center" wrap="nowrap">
                                  <Text size="sm" fw={600} truncate="end">
                                    {z.name || z.zone_id}
                                  </Text>
                                  <Code>{z.zone_id}</Code>
                                </Group>
                                <Text size="xs" c="dimmed" truncate="end">
                                  Hosts: {z.hosts && z.hosts.length > 0 ? z.hosts.join(', ') : '*'}
                                </Text>
                              </Stack>
                            </Paper>
                          ))}
                        </SimpleGrid>
                      ) : (
                        <Text size="xs" c="dimmed">
                          No zones listed in the running config. Add zones below to check them with Test connection.
                        </Text>
                      )}
                    </Stack>
                  ) : (
                    <Text size="xs" c="dimmed">
                      Read-only Cloudflare integration is off in the running config.
                    </Text>
                  )
                ) : (
                  <Text size="xs" c="dimmed">
                    Live integration status is not reported by this node yet.
                  </Text>
                )}

                <CheckResultBox
                  result={cfCheck}
                  error={cfCheckErr}
                  onClose={() => {
                    setCfCheck(null);
                    setCfCheckErr(null);
                  }}
                />
              </Stack>
            </Card>

            <CloudflareExportPanel />

            <Alert color="blue" variant="light" icon={<IconInfoCircle size={16} />} title="How edge blocking and visitor ASN work with Cloudflare">
              <Text size="xs">
                Aegis stays read-only with provider accounts. Use the export panel above to download active bans and upload them to your
                Cloudflare IP list yourself. To pass visitor ASNs, add a Cloudflare Request Header Transform Rule setting{' '}
                <Code>X-Aegis-ASN</Code> to <Code>to_string(ip.src.asnum)</Code> and configure <Code>identity.asn_header</Code>.
              </Text>
            </Alert>

            <CloudflareConnectionCard
              live={liveOrDraft.cloudflare}
              canManage={canManage}
              dirty={dirty}
              onSaved={reloadLive}
              onTest={() => runTest('cloudflare')}
            />

            <Card withBorder padding="md">
              <Stack gap="md">
                <Group justify="space-between" align="center">
                  <div>
                    <Text fw={600}>Zones</Text>
                    <Text size="xs" c="dimmed">
                      Cloudflare zones Aegis can read and verify. Leave Hosts empty to cover all hostnames in the zone.
                    </Text>
                  </div>
                  <Button size="xs" variant="light" leftSection={<IconPlus size={14} />} onClick={openAddZone}>
                    Add zone
                  </Button>
                </Group>

                {cfZones.length === 0 ? (
                  <Text size="sm" c="dimmed">
                    No zones configured.
                  </Text>
                ) : (
                  <Table.ScrollContainer minWidth={560}>
                    <Table striped highlightOnHover verticalSpacing="xs">
                      <Table.Thead>
                        <Table.Tr>
                          <Table.Th>Zone domain</Table.Th>
                          <Table.Th>Zone ID</Table.Th>
                          <Table.Th>Hosts</Table.Th>
                          <Table.Th w={80}>Actions</Table.Th>
                        </Table.Tr>
                      </Table.Thead>
                      <Table.Tbody>
                        {cfZones.map((z, idx) => (
                          <Table.Tr key={`${z.zone_id}-${idx}`}>
                            <Table.Td>
                              <Text size="sm" fw={500}>
                                {z.name || '-'}
                              </Text>
                            </Table.Td>
                            <Table.Td>
                              <Code>{z.zone_id}</Code>
                            </Table.Td>
                            <Table.Td>
                              <Text size="xs" c="dimmed">
                                {z.hosts && z.hosts.length > 0 ? z.hosts.join(', ') : 'All (*)'}
                              </Text>
                            </Table.Td>
                            <Table.Td>
                              <Group gap={2} wrap="nowrap">
                                <Tooltip label="Edit zone" withArrow>
                                  <ActionIcon size="sm" variant="subtle" aria-label="Edit zone" onClick={() => openEditZone(idx)}>
                                    <IconEdit size={14} />
                                  </ActionIcon>
                                </Tooltip>
                                <Tooltip label="Remove zone" withArrow>
                                  <ActionIcon
                                    size="sm"
                                    variant="subtle"
                                    color="red"
                                    aria-label="Remove zone"
                                    onClick={() =>
                                      onChange((c) => {
                                        if (!c.cloudflare?.zones) return;
                                        c.cloudflare.zones = c.cloudflare.zones.filter((_, i) => i !== idx);
                                      })
                                    }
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
                  </Table.ScrollContainer>
                )}
              </Stack>
            </Card>
          </Stack>
        </Tabs.Panel>

        <Tabs.Panel value="alerts">
          <Stack gap="md">
            {!canManage && (
              <Alert color="blue" variant="light" icon={<IconInfoCircle size={16} />} title="Server-locked webhook destinations">
                <Text size="xs">
                  This console is read-only. Webhook URLs can only be added or changed by an admin when writable mode is enabled, or in{' '}
                  <Code>aegis.yaml</Code> on the server.
                </Text>
              </Alert>
            )}

            <Card withBorder padding="md">
              <Stack gap="md">
                <Group justify="space-between" align="center" wrap="wrap" gap="sm">
                  <div>
                    <Text fw={600}>Webhook alerts</Text>
                    <Text size="xs" c="dimmed">
                      Send JSON, Slack, or Discord webhook alerts when denied traffic, token replays, or router drops spike. URLs are stored write-only (0600).
                    </Text>
                  </div>
                  <Group gap="sm">
                    {canManage && (
                      <Tooltip
                        label={dirty ? 'Apply or discard your other unsaved changes first' : 'Add an alert webhook'}
                        withArrow
                        disabled={!dirty}
                      >
                        <span>
                          <Button
                            size="xs"
                            variant="light"
                            disabled={dirty}
                            leftSection={<IconPlus size={14} />}
                            onClick={() => {
                              setEditingWebhook(null);
                              openWebhookModal();
                            }}
                          >
                            Add webhook
                          </Button>
                        </span>
                      </Tooltip>
                    )}
                    <Switch
                      label={<FieldLabel label="Enabled" tip="Enable outbound webhook delivery for configured hooks below." />}
                      checked={alertsCfg.enabled}
                      onChange={(e) => {
                        const v = e.currentTarget.checked;
                        onChange((c) => {
                          if (!c.alerts) c.alerts = { enabled: v };
                          else c.alerts.enabled = v;
                        });
                      }}
                    />
                  </Group>
                </Group>

                {webhooks.length === 0 ? (
                  <Alert color="gray" variant="light" title="No alert webhooks configured">
                    <Text size="xs">
                      {canManage
                        ? 'Click "Add webhook" above to paste a Slack, Discord, or JSON webhook URL. URLs are stored write-only in Aegis\'s secrets folder.'
                        : 'Add one or more destinations under alerts.webhooks in aegis.yaml on the server.'}
                    </Text>
                  </Alert>
                ) : (
                  <Stack gap="sm">
                    {webhooks.map((wh, idx) => {
                      const targetSource = wh.url_env
                        ? 'url_env'
                        : wh.url_file
                          ? 'Managed secret (0600)'
                          : 'url';
                      const effectiveTriggers = wh.triggers?.length ? wh.triggers : ['denial_spike', 'replay_spike'];
                      return (
                        <Paper key={wh.name || idx} withBorder p="sm" radius="md">
                          <Stack gap="sm">
                            <Group justify="space-between" align="center" wrap="wrap" gap="xs">
                              <Group gap="xs">
                                <Text size="sm" fw={600}>
                                  {wh.name}
                                </Text>
                                <Badge size="xs" variant="light">
                                  {wh.format || 'json'}
                                </Badge>
                                <Badge size="xs" variant="outline" color="gray" leftSection={<IconLock size={11} />}>
                                  {targetSource}
                                </Badge>
                              </Group>
                              {canManage && (
                                <Group gap={4}>
                                  <Tooltip label={dirty ? 'Apply or discard unsaved changes first' : 'Edit webhook & URL'} withArrow>
                                    <span>
                                      <ActionIcon
                                        size="sm"
                                        variant="subtle"
                                        disabled={dirty}
                                        aria-label={`Edit ${wh.name}`}
                                        onClick={() => {
                                          setEditingWebhook(wh);
                                          openWebhookModal();
                                        }}
                                      >
                                        <IconEdit size={14} />
                                      </ActionIcon>
                                    </span>
                                  </Tooltip>
                                  <Tooltip label={dirty ? 'Apply or discard unsaved changes first' : 'Delete webhook'} withArrow>
                                    <span>
                                      <ActionIcon
                                        size="sm"
                                        variant="subtle"
                                        color="red"
                                        disabled={dirty}
                                        loading={deletingWebhook === wh.name}
                                        aria-label={`Delete ${wh.name}`}
                                        onClick={() => setConfirmDeleteWebhook(wh.name)}
                                      >
                                        <IconTrash size={14} />
                                      </ActionIcon>
                                    </span>
                                  </Tooltip>
                                </Group>
                              )}
                            </Group>

                            <MultiSelect
                              label={<FieldLabel label="Triggers" tip="Event spikes that trigger this webhook." />}
                              data={ALERT_TRIGGER_OPTIONS}
                              value={effectiveTriggers}
                              onChange={(vals) => {
                                onChange((c) => {
                                  if (!c.alerts?.webhooks?.[idx]) return;
                                  c.alerts.webhooks[idx].triggers = vals;
                                });
                              }}
                            />

                            <SimpleGrid cols={{ base: 1, sm: 3 }} spacing="sm">
                              <NumberInput
                                label={<FieldLabel label="Threshold" tip="Matching events inside the window required to fire (1 to 100,000; default 20)." />}
                                min={1}
                                max={100000}
                                value={wh.threshold || 20}
                                onChange={(val) => {
                                  const n = typeof val === 'number' ? val : Number(val) || 20;
                                  onChange((c) => {
                                    if (!c.alerts?.webhooks?.[idx]) return;
                                    c.alerts.webhooks[idx].threshold = n;
                                  });
                                }}
                              />
                              <TextInput
                                label={<FieldLabel label="Window" tip="Sliding time window for counting events (10s to 24h; default 5m)." />}
                                placeholder="5m"
                                value={wh.window ?? ''}
                                onChange={(e) => {
                                  const v = e.currentTarget.value;
                                  onChange((c) => {
                                    if (!c.alerts?.webhooks?.[idx]) return;
                                    c.alerts.webhooks[idx].window = v;
                                  });
                                }}
                              />
                              <TextInput
                                label={<FieldLabel label="Cooldown" tip="Minimum time between repeated alerts per trigger (10s to 24h; default 15m)." />}
                                placeholder="15m"
                                value={wh.cooldown ?? ''}
                                onChange={(e) => {
                                  const v = e.currentTarget.value;
                                  onChange((c) => {
                                    if (!c.alerts?.webhooks?.[idx]) return;
                                    c.alerts.webhooks[idx].cooldown = v;
                                  });
                                }}
                              />
                            </SimpleGrid>
                          </Stack>
                        </Paper>
                      );
                    })}
                  </Stack>
                )}
              </Stack>
            </Card>
          </Stack>
        </Tabs.Panel>

        <Tabs.Panel value="history">
          <EventHistoryPanel
            draft={draft}
            canPrune={canApply && isAdmin}
            onChange={onChange}
            onEventsPruned={onEventsPruned}
          />
        </Tabs.Panel>
      </Tabs>

      <AlertWebhookModal
        opened={webhookModalOpen}
        editing={editingWebhook}
        onClose={closeWebhookModal}
        onSaved={reloadLive}
      />

      <Modal
        opened={Boolean(confirmDeleteWebhook)}
        onClose={() => setConfirmDeleteWebhook(null)}
        title="Delete alert webhook?"
        size="sm"
      >
        <Stack gap="md">
          <Text size="sm">
            Delete <Code>{confirmDeleteWebhook}</Code> and its stored webhook URL? The URL cannot be recovered after deletion.
          </Text>
          <Group justify="flex-end" gap="xs">
            <Button variant="default" size="xs" onClick={() => setConfirmDeleteWebhook(null)}>
              Cancel
            </Button>
            <Button
              color="red"
              size="xs"
              loading={Boolean(deletingWebhook)}
              onClick={() => {
                const target = confirmDeleteWebhook;
                setConfirmDeleteWebhook(null);
                if (target) void handleDeleteWebhook(target);
              }}
            >
              Delete webhook
            </Button>
          </Group>
        </Stack>
      </Modal>

      <Modal opened={zoneModalOpen} onClose={closeZoneModal} title={editZoneIdx === null ? 'Add Cloudflare zone' : 'Edit Cloudflare zone'} size="md">
        <form onSubmit={saveZone}>
          <Stack gap="sm">
            {zoneErr && (
              <Alert color="red" variant="light">
                {zoneErr}
              </Alert>
            )}
            <TextInput
              label={<FieldLabel label="Zone domain" tip="Primary domain name in Cloudflare, such as example.com." />}
              placeholder="example.com"
              value={zName}
              onChange={(e) => setZName(e.currentTarget.value)}
              required
            />
            <TextInput
              label={<FieldLabel label="Zone ID" tip="Found on the right sidebar of the domain's Overview page in the Cloudflare dashboard." />}
              placeholder="32-character hex zone ID"
              value={zID}
              onChange={(e) => setZID(e.currentTarget.value)}
              required
            />
            <TextInput
              label={<FieldLabel label="Hosts (optional)" tip="Hostnames or *.suffix covered by this zone. Leave blank to match all hosts." />}
              placeholder="example.com, *.example.com"
              value={zHosts}
              onChange={(e) => setZHosts(e.currentTarget.value)}
            />
            <Group justify="flex-end" mt="sm">
              <Button variant="default" onClick={closeZoneModal}>
                Cancel
              </Button>
              <Button type="submit">Save zone</Button>
            </Group>
          </Stack>
        </form>
      </Modal>
    </Stack>
  );
}
