import { useEffect, useState } from 'react';
import {
  Alert,
  Badge,
  Button,
  Card,
  Checkbox,
  Code,
  Group,
  Modal,
  MultiSelect,
  NumberInput,
  PasswordInput,
  Select,
  SimpleGrid,
  Stack,
  Switch,
  Text,
  TextInput,
} from '@mantine/core';
import { notifications } from '@mantine/notifications';
import { IconCheck, IconLock, IconPlugConnected } from '@tabler/icons-react';
import { api } from '../api/client';
import { AegisConfig, WebhookAlertConfig } from '../api/configTypes';
import { FieldLabel } from './FieldLabel';

const ALERT_TRIGGER_OPTIONS = [
  { value: 'denial_spike', label: 'Denied & failed-challenge spikes' },
  { value: 'replay_spike', label: 'Token replay & mismatch spikes' },
  { value: 'firewall_spike', label: 'Router firewall drop spikes' },
];

const WEBHOOK_NAME_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;

interface CloudflareCardProps {
  live: AegisConfig['cloudflare'];
  canManage: boolean;
  dirty?: boolean;
  onSaved: () => Promise<void>;
  onTest: () => Promise<void>;
}

export function CloudflareConnectionCard({ live, canManage, dirty = false, onSaved, onTest }: CloudflareCardProps) {
  const [enabled, setEnabled] = useState(Boolean(live?.enabled));
  const [apiToken, setApiToken] = useState('');
  const [clearToken, setClearToken] = useState(false);
  const [accountID, setAccountID] = useState(live?.account_id ?? '');
  const [saving, setSaving] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    setEnabled(Boolean(live?.enabled));
    setAccountID(live?.account_id ?? '');
  }, [live?.enabled, live?.account_id]);

  const hasSavedToken = Boolean(live?.api_token_env || live?.api_token_file);

  const submit = async (andTest: boolean) => {
    setErr(null);
    setSaving(true);
    try {
      await api.saveCloudflareConnection({
        enabled,
        api_token: apiToken.trim() || undefined,
        clear_api_token: clearToken || undefined,
        account_id: accountID.trim(),
      });
      setApiToken('');
      setClearToken(false);
      await onSaved();
      notifications.show({
        color: 'teal',
        title: 'Cloudflare connection saved',
        message: 'Stored read-only token securely (0600, write-only) and reloaded Aegis.',
      });
      if (andTest) {
        await onTest();
      }
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Failed to save Cloudflare connection.');
    } finally {
      setSaving(false);
    }
  };

  return (
    <Card withBorder padding="md">
      <Stack gap="md">
        <Group justify="space-between" align="center" wrap="wrap" gap="sm">
          <div>
            <Group gap="xs">
              <Text fw={600}>Cloudflare connection</Text>
              <Badge size="xs" variant="light" color={canManage ? 'teal' : 'gray'}>
                {canManage ? 'Write-only token' : 'Server only'}
              </Badge>
            </Group>
            <Text size="xs" c="dimmed">
              Use a scoped read-only API token (Zone Read, optional Account Tunnel Read). API endpoint stays pinned to official Cloudflare.
            </Text>
          </div>
          <Switch
            label={<FieldLabel label="Enabled" tip="Enable read-only Cloudflare API checks and zone lookups." />}
            checked={enabled}
            disabled={!canManage}
            onChange={(e) => setEnabled(e.currentTarget.checked)}
          />
        </Group>

        {err && (
          <Alert color="red" variant="light" py="xs">
            <Text size="xs">{err}</Text>
          </Alert>
        )}

        <SimpleGrid cols={{ base: 1, sm: 3 }} spacing="md">
          <Stack gap={4}>
            <PasswordInput
              label={
                <Group gap={6}>
                  <FieldLabel label="Read-only API token" tip="Stored write-only (0600) in Aegis's secrets folder; never returned over the API." />
                  {hasSavedToken && !clearToken && (
                    <Badge size="xs" variant="light" color="teal">
                      Saved
                    </Badge>
                  )}
                </Group>
              }
              placeholder={hasSavedToken ? 'Already set — paste to replace' : 'Paste Cloudflare read-only token'}
              value={apiToken}
              disabled={!canManage || clearToken}
              onChange={(e) => setApiToken(e.currentTarget.value)}
            />
            {canManage && hasSavedToken && (
              <Checkbox
                size="xs"
                label="Clear saved token"
                checked={clearToken}
                onChange={(e) => {
                  setClearToken(e.currentTarget.checked);
                  if (e.currentTarget.checked) setApiToken('');
                }}
              />
            )}
          </Stack>

          <TextInput
            label={<FieldLabel label="API base URL" tip="Pinned to official Cloudflare API v4 so tokens can never be sent elsewhere." />}
            value={live?.api_base_url || 'https://api.cloudflare.com/client/v4'}
            disabled
            rightSection={<IconLock size={14} />}
          />

          <TextInput
            label={<FieldLabel label="Account ID (optional)" tip="Needed only for account-owned tokens or tunnel listings." />}
            placeholder="Optional"
            value={accountID}
            disabled={!canManage}
            onChange={(e) => setAccountID(e.currentTarget.value)}
          />
        </SimpleGrid>

        {canManage && (
          <Group justify="space-between" align="center" gap="xs" wrap="wrap">
            {dirty ? (
              <Text size="xs" c="yellow">
                Apply or discard your other unsaved changes above before saving this connection.
              </Text>
            ) : (
              <span />
            )}
            <Group gap="xs">
              <Button size="xs" variant="default" loading={saving} disabled={dirty} leftSection={<IconCheck size={14} />} onClick={() => void submit(false)}>
                Save &amp; apply
              </Button>
              <Button size="xs" loading={saving} disabled={dirty} leftSection={<IconPlugConnected size={14} />} onClick={() => void submit(true)}>
                Save &amp; test connection
              </Button>
            </Group>
          </Group>
        )}
      </Stack>
    </Card>
  );
}

interface WebhookModalProps {
  opened: boolean;
  editing: WebhookAlertConfig | null;
  onClose: () => void;
  onSaved: () => Promise<void>;
}

export function AlertWebhookModal({ opened, editing, onClose, onSaved }: WebhookModalProps) {
  const [name, setName] = useState('');
  const [url, setUrl] = useState('');
  const [format, setFormat] = useState<'json' | 'slack' | 'discord'>('slack');
  const [triggers, setTriggers] = useState<string[]>(['denial_spike', 'replay_spike']);
  const [threshold, setThreshold] = useState<number>(20);
  const [windowVal, setWindowVal] = useState('5m');
  const [cooldown, setCooldown] = useState('15m');
  const [allowHTTP, setAllowHTTP] = useState(false);
  const [saving, setSaving] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    if (!opened) return;
    setErr(null);
    setUrl('');
    if (editing) {
      setName(editing.name);
      setFormat((editing.format as 'json' | 'slack' | 'discord') || 'json');
      setTriggers(editing.triggers?.length ? editing.triggers : ['denial_spike', 'replay_spike']);
      setThreshold(editing.threshold || 20);
      setWindowVal(editing.window || '5m');
      setCooldown(editing.cooldown || '15m');
      setAllowHTTP(Boolean(editing.allow_insecure_http));
    } else {
      setName('');
      setFormat('slack');
      setTriggers(['denial_spike', 'replay_spike']);
      setThreshold(20);
      setWindowVal('5m');
      setCooldown('15m');
      setAllowHTTP(false);
    }
  }, [opened, editing]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(null);
    const cleanName = editing ? editing.name : name.trim().toLowerCase();
    if (!editing && !WEBHOOK_NAME_RE.test(cleanName)) {
      setErr('Name must start with a letter/digit and use only lowercase letters, digits, - or _.');
      return;
    }
    if (!editing && !url.trim()) {
      setErr('Webhook URL is required.');
      return;
    }
    setSaving(true);
    try {
      await api.saveAlertWebhook({
        name: cleanName,
        url: url.trim() || undefined,
        format,
        triggers,
        threshold,
        window: windowVal.trim() || '5m',
        cooldown: cooldown.trim() || '15m',
        allow_insecure_http: allowHTTP,
      });
      await onSaved();
      notifications.show({
        color: 'teal',
        title: editing ? 'Webhook updated' : 'Webhook added',
        message: 'Stored webhook URL write-only (0600) and reloaded Aegis.',
      });
      onClose();
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : 'Failed to save webhook.');
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal opened={opened} onClose={onClose} title={editing ? `Edit webhook: ${editing.name}` : 'Add alert webhook'} size="md">
      <form onSubmit={(e) => void handleSubmit(e)}>
        <Stack gap="sm">
          {err && (
            <Alert color="red" variant="light" py="xs">
              <Text size="xs">{err}</Text>
            </Alert>
          )}
          <SimpleGrid cols={2} spacing="sm">
            <TextInput
              label={<FieldLabel label="Name" tip="Short identifier such as ops-slack or discord-sec." />}
              placeholder="ops-slack"
              value={name}
              disabled={Boolean(editing)}
              onChange={(e) => setName(e.currentTarget.value)}
              required
            />
            <Select
              label={<FieldLabel label="Format" tip="Payload shape expected by the receiving service." />}
              data={[
                { value: 'slack', label: 'Slack' },
                { value: 'discord', label: 'Discord' },
                { value: 'json', label: 'Generic JSON' },
              ]}
              value={format}
              allowDeselect={false}
              onChange={(v) => v && setFormat(v as 'json' | 'slack' | 'discord')}
            />
          </SimpleGrid>

          <PasswordInput
            label={<FieldLabel label="Webhook URL" tip="Stored write-only (0600) so embedded Slack/Discord tokens never appear in aegis.yaml." />}
            placeholder={editing ? 'Leave blank to keep existing URL, or paste new URL' : 'https://hooks.slack.com/services/...'}
            value={url}
            onChange={(e) => setUrl(e.currentTarget.value)}
            required={!editing}
          />

          <MultiSelect
            label={<FieldLabel label="Triggers" tip="Event spikes that send a notification to this webhook." />}
            data={ALERT_TRIGGER_OPTIONS}
            value={triggers}
            onChange={setTriggers}
          />

          <SimpleGrid cols={3} spacing="sm">
            <NumberInput
              label="Threshold"
              min={1}
              max={100000}
              value={threshold}
              onChange={(v) => setThreshold(typeof v === 'number' ? v : Number(v) || 20)}
            />
            <TextInput label="Window" value={windowVal} onChange={(e) => setWindowVal(e.currentTarget.value)} />
            <TextInput label="Cooldown" value={cooldown} onChange={(e) => setCooldown(e.currentTarget.value)} />
          </SimpleGrid>

          <Switch
            size="xs"
            label="Allow plaintext http:// (local LAN webhook receivers only)"
            checked={allowHTTP}
            disabled={Boolean(editing && !url.trim())}
            onChange={(e) => setAllowHTTP(e.currentTarget.checked)}
          />

          <Text size="xs" c="dimmed">
            Saved directly into <Code>/var/lib/aegis/secrets/</Code> (0600) and applied immediately.
          </Text>

          <Group justify="flex-end" mt="xs">
            <Button variant="default" onClick={onClose}>
              Cancel
            </Button>
            <Button type="submit" loading={saving}>
              {editing ? 'Save webhook' : 'Add webhook'}
            </Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}
