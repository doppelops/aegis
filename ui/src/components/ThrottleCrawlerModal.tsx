import { useEffect, useState } from 'react';
import {
  Alert,
  Button,
  Group,
  Modal,
  NumberInput,
  SegmentedControl,
  Select,
  Stack,
  TagsInput,
  Text,
  TextInput,
} from '@mantine/core';
import { notifications } from '@mantine/notifications';
import { IconGauge } from '@tabler/icons-react';
import { api, PluginPanel, PluginScalar, PluginTableRow } from '../api/client';
import type { ThrottleTarget } from '../utils/ruleActions';

interface Props {
  target: ThrottleTarget | null;
  panel: PluginPanel | null;
  onClose: () => void;
  onSaved: (updated: PluginPanel) => void;
}

function asStringList(v: unknown): string[] {
  return Array.isArray(v) ? v.map((item) => String(item).trim()).filter(Boolean) : [];
}

function asNumber(v: unknown, fallback: number): number {
  return typeof v === 'number' && Number.isFinite(v) ? v : fallback;
}

function existingRules(panel: PluginPanel | null): PluginTableRow[] {
  const field = panel?.fields?.find((f) => f.key === 'rules' && f.kind === 'table');
  return Array.isArray(field?.value) ? (field.value as PluginTableRow[]) : [];
}

function currentPanelMode(panel: PluginPanel | null): string {
  const field = panel?.fields?.find((f) => f.key === 'mode');
  return typeof field?.value === 'string' ? field.value : '';
}

/** Quick modal launched from an Events or Traffic & agents row to create or update a crawler pacing rule. */
export function ThrottleCrawlerModal({ target, panel, onClose, onSaved }: Props) {
  const [name, setName] = useState('');
  const [verified, setVerified] = useState<string[]>([]);
  const [uaContains, setUaContains] = useState<string[]>([]);
  const [rate, setRate] = useState<number>(30);
  const [burst, setBurst] = useState<number>(10);
  const [per, setPer] = useState<string>('crawler');
  const [ruleMode, setRuleMode] = useState<string>('');
  const [enableAddon, setEnableAddon] = useState<string>('enforce');
  const [hosts, setHosts] = useState<string[]>([]);
  const [pathPrefixes, setPathPrefixes] = useState<string[]>([]);
  const [updatingExisting, setUpdatingExisting] = useState(false);
  const [saving, setSaving] = useState(false);

  const panelMode = currentPanelMode(panel);

  useEffect(() => {
    if (!target) return;
    const rows = existingRules(panel);
    const match = rows.find((r) => String(r.name ?? '').trim().toLowerCase() === target.name.toLowerCase());
    if (match) {
      setUpdatingExisting(true);
      setName(String(match.name ?? target.name));
      setVerified(asStringList(match.verified));
      setUaContains(asStringList(match.user_agent_contains));
      setRate(asNumber(match.rate_per_minute, 30));
      setBurst(asNumber(match.burst, 10));
      setPer(String(match.per || 'crawler'));
      setRuleMode(String(match.mode ?? ''));
      setHosts(asStringList(match.hosts));
      setPathPrefixes(asStringList(match.path_prefixes));
    } else {
      setUpdatingExisting(false);
      setName(target.name);
      setVerified(target.verified ? [target.verified] : []);
      setUaContains(!target.verified && target.uaSubstring ? [target.uaSubstring] : []);
      setRate(30);
      setBurst(10);
      setPer('crawler');
      setRuleMode('');
      setHosts([]);
      setPathPrefixes([]);
    }
    setEnableAddon('enforce');
  }, [target, panel]);

  const handleSave = async () => {
    if (!panel || !target) return;
    const cleanName = name.trim();
    if (!cleanName) {
      notifications.show({ color: 'yellow', title: 'Rule name required', message: 'Enter a short name for this pacing rule.' });
      return;
    }
    if (verified.length === 0 && uaContains.length === 0) {
      notifications.show({
        color: 'yellow',
        title: 'Match criteria required',
        message: 'Add at least one verified crawler name or User-Agent text to match.',
      });
      return;
    }
    const row: PluginTableRow = {
      name: cleanName,
      verified,
      user_agent_contains: uaContains,
      rate_per_minute: Math.max(1, Math.round(rate)),
      burst: Math.max(1, Math.round(burst)),
      per,
      mode: ruleMode,
      hosts,
      path_prefixes: pathPrefixes,
    };

    const current = existingRules(panel);
    const idx = current.findIndex((r) => String(r.name ?? '').trim().toLowerCase() === cleanName.toLowerCase());
    // Put a brand-new specific rule first so it runs before any catch-all rule such as verified-crawlers (*).
    const nextRules =
      idx >= 0 ? current.map((r, i) => (i === idx ? row : r)) : [row, ...current];

    const payload: Record<string, PluginScalar | PluginTableRow[]> = { rules: nextRules };
    if (panelMode === 'off' && enableAddon && enableAddon !== 'off') {
      payload.mode = enableAddon;
    }

    setSaving(true);
    try {
      const updated = await api.updatePlugin(panel.id, payload);
      onSaved(updated);
      notifications.show({
        color: 'teal',
        title: updatingExisting ? 'Pacing rule updated' : 'Pacing rule added',
        message: `${cleanName}: ${row.rate_per_minute}/min (burst ${row.burst}, per ${per}).`,
      });
      onClose();
    } catch (err) {
      notifications.show({
        color: 'red',
        title: 'Could not save pacing rule',
        message: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal
      opened={Boolean(target && panel)}
      onClose={onClose}
      title={
        <Group gap="xs">
          <IconGauge size={18} />
          <Text fw={600} size="sm">
            {updatingExisting ? `Update crawler pacing: ${name}` : `Throttle crawler: ${target?.label ?? ''}`}
          </Text>
        </Group>
      }
      size="md"
    >
      <Stack gap="sm">
        <Text size="xs" c="dimmed">
          Limits how fast this crawler can hit your sites. Extra requests receive HTTP 429 with a Retry-After header
          instead of being banned. You can manage all pacing rules anytime under Add-ons.
        </Text>

        {panelMode === 'off' && (
          <Alert color="yellow" variant="light" title="Crawler pacing is currently Off">
            <Stack gap="xs">
              <Text size="xs">Choose what mode to switch Crawler pacing to when saving this rule:</Text>
              <SegmentedControl
                size="xs"
                value={enableAddon}
                onChange={setEnableAddon}
                data={[
                  { value: 'enforce', label: 'Enforce (HTTP 429)' },
                  { value: 'observe', label: 'Watch only' },
                  { value: 'off', label: 'Leave Off' },
                ]}
              />
            </Stack>
          </Alert>
        )}

        <TextInput
          label="Rule name"
          description="Short identifier shown in metrics and logs."
          size="xs"
          value={name}
          onChange={(e) => setName(e.currentTarget.value)}
        />

        <TagsInput
          label="Verified crawler names"
          description="Matches verified bots (for example applebot, googlebot, or * for all verified crawlers)."
          size="xs"
          value={verified}
          onChange={setVerified}
          placeholder="Press Enter to add"
        />

        <TagsInput
          label="User-Agent contains"
          description="Matches any request whose User-Agent includes one of these strings (case-insensitive)."
          size="xs"
          value={uaContains}
          onChange={setUaContains}
          placeholder="Press Enter to add"
        />

        <Group grow>
          <NumberInput
            label="Requests per minute"
            size="xs"
            min={1}
            max={1000000}
            value={rate}
            onChange={(v) => setRate(typeof v === 'number' ? v : 30)}
          />
          <NumberInput
            label="Burst"
            description="Short spike allowed above steady rate."
            size="xs"
            min={1}
            max={100000}
            value={burst}
            onChange={(v) => setBurst(typeof v === 'number' ? v : 10)}
          />
        </Group>

        <Group grow>
          <Select
            label="Count limit per"
            size="xs"
            value={per}
            onChange={(v) => setPer(v || 'crawler')}
            allowDeselect={false}
            data={[
              { value: 'crawler', label: 'Crawler (all IPs combined)' },
              { value: 'prefix', label: 'Subnet (/24 or /48)' },
              { value: 'ip', label: 'Single IP' },
            ]}
          />
          <Select
            label="Rule mode"
            size="xs"
            value={ruleMode}
            onChange={(v) => setRuleMode(v ?? '')}
            allowDeselect={false}
            data={[
              { value: '', label: 'Use add-on mode' },
              { value: 'enforce', label: 'Enforce (HTTP 429)' },
              { value: 'observe', label: 'Watch only' },
              { value: 'off', label: 'Paused (Off)' },
            ]}
          />
        </Group>

        <Group justify="flex-end" mt="xs">
          <Button variant="default" size="xs" onClick={onClose} disabled={saving}>
            Cancel
          </Button>
          <Button size="xs" loading={saving} onClick={() => void handleSave()}>
            {updatingExisting ? 'Update pacing rule' : 'Save pacing rule'}
          </Button>
        </Group>
      </Stack>
    </Modal>
  );
}
