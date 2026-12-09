import { useEffect, useState } from 'react';
import {
  Badge,
  Button,
  Card,
  Divider,
  Group,
  NumberInput,
  Select,
  SimpleGrid,
  Stack,
  Switch,
  Text,
  TextInput,
  Title,
} from '@mantine/core';
import { IconCheck, IconDeviceFloppy } from '@tabler/icons-react';
import { AegisConfig } from '../api/configTypes';

interface Props {
  cfg: AegisConfig | null;
  canApply: boolean;
  saving: boolean;
  onSave: (next: AegisConfig) => Promise<void>;
  onValidate: (next: AegisConfig) => Promise<void>;
}

export function IntegrationsPage({ cfg, canApply, saving, onSave, onValidate }: Props) {
  const [draft, setDraft] = useState<AegisConfig | null>(cfg);

  useEffect(() => {
    if (cfg) setDraft(structuredClone(cfg));
  }, [cfg]);

  if (!draft) return <Text c="dimmed">Loading integrations...</Text>;

  const cs = draft.crowdsec;
  const cf = draft.cloudflare;

  const update = (fn: (c: AegisConfig) => void) => {
    const next = structuredClone(draft);
    fn(next);
    setDraft(next);
  };

  return (
    <Stack gap="md">
      <Group justify="space-between" align="center" wrap="wrap">
        <div>
          <Title order={2}>Edge Integrations</Title>
          <Text size="sm" c="dimmed">
            Configure bidirectional CrowdSec LAPI sync and Cloudflare Edge Exporter (Custom IP List, ASN WAF Rule, Under Attack)
          </Text>
        </div>
        <Group gap="xs">
          <Button variant="light" size="sm" loading={saving} leftSection={<IconCheck size={16} />} onClick={() => onValidate(draft)}>
            Validate
          </Button>
          <Button size="sm" color="teal" loading={saving} disabled={!canApply} leftSection={<IconDeviceFloppy size={16} />} onClick={() => onSave(draft)}>
            Save &amp; Apply
          </Button>
        </Group>
      </Group>

      <Card withBorder padding="md">
        <Stack gap="md">
          <Group justify="space-between">
            <div>
              <Group gap="xs">
                <Text fw={600}>CrowdSec LAPI</Text>
                <Badge color={cs.enabled || cs.push_alerts ? 'teal' : 'gray'} variant="light" size="xs">
                  {cs.enabled || cs.push_alerts ? 'Active' : 'Off'}
                </Badge>
              </Group>
              <Text size="xs" c="dimmed">
                Pull active bans/captchas from CrowdSec LAPI and push high-confidence challenge-abuse alerts back.
              </Text>
            </div>
            <Group gap="md">
              <Switch
                label="Pull Decisions"
                checked={cs.enabled}
                onChange={(e) => {
                  const v = e.currentTarget.checked;
                  update((c) => { c.crowdsec.enabled = v; });
                }}
              />
              <Switch
                label="Push Alerts"
                checked={cs.push_alerts}
                onChange={(e) => {
                  const v = e.currentTarget.checked;
                  update((c) => { c.crowdsec.push_alerts = v; });
                }}
              />
            </Group>
          </Group>

          <SimpleGrid cols={{ base: 1, sm: 3 }} spacing="md">
            <TextInput
              label="LAPI URL"
              placeholder="http://127.0.0.1:8080"
              value={cs.lapi_url}
              onChange={(e) => { const v = e.currentTarget.value; update((c) => { c.crowdsec.lapi_url = v; }); }}
            />
            <TextInput
              label="Poll Interval"
              value={cs.poll_interval}
              onChange={(e) => { const v = e.currentTarget.value; update((c) => { c.crowdsec.poll_interval = v; }); }}
            />
            <TextInput
              label="Watcher Machine ID"
              placeholder="aegis-edge-1"
              value={cs.machine_id}
              onChange={(e) => { const v = e.currentTarget.value; update((c) => { c.crowdsec.machine_id = v; }); }}
            />
          </SimpleGrid>

          <SimpleGrid cols={{ base: 1, sm: 4 }} spacing="md">
            <NumberInput
              label="Alert Threshold"
              min={1}
              max={1000}
              value={cs.alert_threshold}
              onChange={(v) => typeof v === 'number' && update((c) => { c.crowdsec.alert_threshold = v; })}
            />
            <TextInput
              label="Alert Window"
              value={cs.alert_window}
              onChange={(e) => { const v = e.currentTarget.value; update((c) => { c.crowdsec.alert_window = v; }); }}
            />
            <TextInput
              label="Ban Decision TTL"
              value={cs.alert_decision_ttl}
              onChange={(e) => { const v = e.currentTarget.value; update((c) => { c.crowdsec.alert_decision_ttl = v; }); }}
            />
            <Switch
              mt="lg"
              label="Allow HTTP (LAN)"
              checked={cs.allow_insecure_http}
              onChange={(e) => { const v = e.currentTarget.checked; update((c) => { c.crowdsec.allow_insecure_http = v; }); }}
            />
          </SimpleGrid>
        </Stack>
      </Card>

      <Card withBorder padding="md">
        <Stack gap="md">
          <Group justify="space-between" wrap="wrap">
            <div>
              <Group gap="xs">
                <Text fw={600}>Cloudflare Edge Exporter</Text>
                <Badge color={!cf.enabled ? 'gray' : cf.dry_run ? 'yellow' : 'teal'} variant="light" size="xs">
                  {!cf.enabled ? 'Off' : cf.dry_run ? 'Dry-Run Mode' : 'Live Writes'}
                </Badge>
              </Group>
              <Text size="xs" c="dimmed">
                Push manual bans and confirmed cookie replays to a Cloudflare Custom IP List, managed ASN WAF rule, and hysteresis-gated Under Attack trigger.
              </Text>
            </div>
            <Group gap="md">
              <Switch
                label="Enabled"
                checked={cf.enabled}
                onChange={(e) => { const v = e.currentTarget.checked; update((c) => { c.cloudflare.enabled = v; }); }}
              />
              <Switch
                label="Dry-Run (Safe)"
                color="yellow"
                checked={cf.dry_run}
                onChange={(e) => { const v = e.currentTarget.checked; update((c) => { c.cloudflare.dry_run = v; }); }}
              />
              <Switch
                label="Writer Node"
                checked={cf.writer_enabled}
                onChange={(e) => { const v = e.currentTarget.checked; update((c) => { c.cloudflare.writer_enabled = v; }); }}
              />
            </Group>
          </Group>

          <SimpleGrid cols={{ base: 1, sm: 4 }} spacing="md">
            <TextInput
              label="Account ID"
              value={cf.account_id}
              onChange={(e) => { const v = e.currentTarget.value; update((c) => { c.cloudflare.account_id = v; }); }}
            />
            <TextInput
              label="Custom IP List ID"
              value={cf.list_id}
              onChange={(e) => { const v = e.currentTarget.value; update((c) => { c.cloudflare.list_id = v; }); }}
            />
            <NumberInput
              label="Max List Items"
              min={1}
              max={10000}
              value={cf.max_items}
              onChange={(v) => typeof v === 'number' && update((c) => { c.cloudflare.max_items = v; })}
            />
            <TextInput
              label="Item TTL"
              value={cf.item_ttl}
              onChange={(e) => { const v = e.currentTarget.value; update((c) => { c.cloudflare.item_ttl = v; }); }}
            />
          </SimpleGrid>

          <Divider label="Optional Single Aegis-Owned ASN WAF Custom Rule" labelPosition="left" />
          <Switch
            label="Sync manual ASN bans to Cloudflare Custom WAF rule"
            checked={cf.asn_rule.enabled}
            onChange={(e) => { const v = e.currentTarget.checked; update((c) => { c.cloudflare.asn_rule.enabled = v; }); }}
          />
          {cf.asn_rule.enabled && (
            <SimpleGrid cols={{ base: 1, sm: 4 }} spacing="md">
              <TextInput label="Zone ID" value={cf.asn_rule.zone_id} onChange={(e) => { const v = e.currentTarget.value; update((c) => { c.cloudflare.asn_rule.zone_id = v; }); }} />
              <TextInput label="Ruleset ID" value={cf.asn_rule.ruleset_id} onChange={(e) => { const v = e.currentTarget.value; update((c) => { c.cloudflare.asn_rule.ruleset_id = v; }); }} />
              <TextInput label="Rule ID" value={cf.asn_rule.rule_id} onChange={(e) => { const v = e.currentTarget.value; update((c) => { c.cloudflare.asn_rule.rule_id = v; }); }} />
              <Select label="Action" data={['managed_challenge', 'js_challenge', 'block']} value={cf.asn_rule.action} onChange={(v) => v && update((c) => { c.cloudflare.asn_rule.action = v; })} />
            </SimpleGrid>
          )}

          <Divider label="Optional Hysteresis-Gated Under Attack Mode" labelPosition="left" />
          <Switch
            label="Toggle Cloudflare Under Attack security level on abuse spikes"
            checked={cf.under_attack.enabled}
            onChange={(e) => { const v = e.currentTarget.checked; update((c) => { c.cloudflare.under_attack.enabled = v; }); }}
          />
          {cf.under_attack.enabled && (
            <SimpleGrid cols={{ base: 1, sm: 5 }} spacing="md">
              <TextInput label="Zone ID" value={cf.under_attack.zone_id} onChange={(e) => { const v = e.currentTarget.value; update((c) => { c.cloudflare.under_attack.zone_id = v; }); }} />
              <NumberInput label="Enable At" min={1} max={100000} value={cf.under_attack.enable_threshold} onChange={(v) => typeof v === 'number' && update((c) => { c.cloudflare.under_attack.enable_threshold = v; })} />
              <NumberInput label="Disable At" min={0} max={cf.under_attack.enable_threshold - 1} value={cf.under_attack.disable_threshold} onChange={(v) => typeof v === 'number' && update((c) => { c.cloudflare.under_attack.disable_threshold = v; })} />
              <TextInput label="Min Hold" value={cf.under_attack.min_hold} onChange={(e) => { const v = e.currentTarget.value; update((c) => { c.cloudflare.under_attack.min_hold = v; }); }} />
              <Select label="Baseline" data={['off', 'essentially_off', 'low', 'medium', 'high']} value={cf.under_attack.baseline_security_level} onChange={(v) => v && update((c) => { c.cloudflare.under_attack.baseline_security_level = v; })} />
            </SimpleGrid>
          )}
        </Stack>
      </Card>
    </Stack>
  );
}
