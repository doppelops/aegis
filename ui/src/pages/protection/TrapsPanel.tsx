import {
  Alert,
  Card,
  Code,
  Paper,
  SegmentedControl,
  Select,
  SimpleGrid,
  Stack,
  Switch,
  Text,
  Textarea,
  TextInput,
  Group,
} from '@mantine/core';
import { IconAlertTriangle } from '@tabler/icons-react';
import { AegisConfig, TrapsConfig } from '../../api/configTypes';
import { FieldLabel } from '../../components/FieldLabel';

interface Props {
  draft: AegisConfig;
  onChange: (updater: (c: AegisConfig) => void) => void;
}

const TRAP_PRESETS = [
  {
    id: 'wordpress',
    label: 'WordPress scanner probes',
    desc: 'Matches /wp-login.php, /xmlrpc.php, /wp-admin/*, and /wp-includes/*. Never use in front of a real WordPress site.',
  },
  {
    id: 'dotfiles',
    label: 'Secrets & dotfiles',
    desc: 'Matches /.env, /.git/*, /.svn/*, /.htaccess, and /.DS_Store.',
  },
];

const defaultTraps = (): TrapsConfig => ({
  enabled: false,
  action: 'ban',
  ban_ttl: '24h',
  status_code: 404,
});

const splitLinesOrCommas = (raw: string) =>
  raw
    .split(/[\r\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean);

export function TrapsPanel({ draft, onChange }: Props) {
  const traps: TrapsConfig = {
    ...defaultTraps(),
    ...(draft.traps ?? {}),
  };
  const activePresets = traps.presets ?? [];

  const updateTraps = (fn: (t: TrapsConfig) => void) => {
    onChange((c) => {
      if (!c.traps) c.traps = defaultTraps();
      if (!c.traps.action) c.traps.action = 'ban';
      if (!c.traps.ban_ttl) c.traps.ban_ttl = '24h';
      if (!c.traps.status_code) c.traps.status_code = 404;
      fn(c.traps);
    });
  };

  const togglePreset = (id: string, enabled: boolean) => {
    updateTraps((t) => {
      const list = [...(t.presets ?? [])];
      if (enabled && !list.includes(id)) list.push(id);
      t.presets = enabled ? list : list.filter((p) => p !== id);
    });
  };

  return (
    <Stack gap="md">
      <Alert color="yellow" variant="light" icon={<IconAlertTriangle size={18} />} title="Check before turning trap paths on">
        <Text size="xs">
          Never enable the WordPress preset in front of a real WordPress site. Add your own public IP to <Code>Never ban</Code> below before
          testing a trap path so you do not lock yourself out.
        </Text>
      </Alert>

      <Card withBorder padding="md">
        <Stack gap="md">
          <Group justify="space-between" align="center" wrap="wrap" gap="sm">
            <div>
              <Text fw={600}>Built-in trap paths</Text>
              <Text size="xs" c="dimmed">
                Turns decoy probe URLs into immediate refusals and optional IP bans in proxy mode. Watch-only sites record hits without blocking.
              </Text>
            </div>
            <Switch
              label={<FieldLabel label="Enabled" tip="Enable built-in trap paths (requires at least one preset or custom path)." />}
              checked={Boolean(traps.enabled)}
              onChange={(e) => {
                const v = e.currentTarget.checked;
                updateTraps((t) => {
                  t.enabled = v;
                });
              }}
            />
          </Group>

          <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="sm">
            {TRAP_PRESETS.map((p) => {
              const checked = activePresets.includes(p.id);
              return (
                <Paper key={p.id} withBorder p="sm" radius="md">
                  <Group justify="space-between" wrap="nowrap" gap="sm">
                    <div>
                      <Text size="sm" fw={600}>
                        {p.label}
                      </Text>
                      <Text size="xs" c="dimmed">
                        {p.desc}
                      </Text>
                    </div>
                    <Switch checked={checked} onChange={(e) => togglePreset(p.id, e.currentTarget.checked)} />
                  </Group>
                </Paper>
              );
            })}
          </SimpleGrid>

          <Textarea
            label={
              <FieldLabel
                label="Custom trap paths"
                tip="Exact paths (for example /backup.sql) or /prefix/* wildcard paths, one per line. Must start with /."
              />
            }
            placeholder={'/phpmyadmin/*\n/backup.sql'}
            minRows={3}
            styles={{ input: { fontFamily: 'var(--mantine-font-family-monospace)' } }}
            value={(traps.paths ?? []).join('\n')}
            onChange={(e) => {
              const lines = splitLinesOrCommas(e.currentTarget.value);
              updateTraps((t) => {
                t.paths = lines;
              });
            }}
          />

          <SimpleGrid cols={{ base: 1, sm: 3 }} spacing="md">
            <div>
              <Text size="sm" fw={500} mb={6}>
                <FieldLabel
                  label="On trap hit"
                  tip="Ban IP refuses the probe and bans the sender IP for the duration below (skipped for cross-site fetches). Refuse only rejects the single request."
                />
              </Text>
              <SegmentedControl
                fullWidth
                value={traps.action === 'deny' ? 'deny' : 'ban'}
                onChange={(v) =>
                  updateTraps((t) => {
                    t.action = v === 'deny' ? 'deny' : 'ban';
                  })
                }
                data={[
                  { value: 'ban', label: 'Ban IP' },
                  { value: 'deny', label: 'Refuse only' },
                ]}
              />
            </div>

            <TextInput
              label={<FieldLabel label="Ban duration" tip="How long a trap auto-ban lasts (1m to 720h, default 24h)." />}
              placeholder="24h"
              disabled={traps.action === 'deny'}
              value={traps.ban_ttl || '24h'}
              onChange={(e) => {
                const v = e.currentTarget.value;
                updateTraps((t) => {
                  t.ban_ttl = v;
                });
              }}
            />

            <Select
              label={<FieldLabel label="HTTP status" tip="HTTP status returned to the trapped request." />}
              value={String(traps.status_code || 404)}
              allowDeselect={false}
              data={[
                { value: '404', label: '404 Not Found (default)' },
                { value: '403', label: '403 Forbidden' },
                { value: '410', label: '410 Gone' },
                { value: '418', label: "418 I'm a teapot" },
              ]}
              onChange={(v) => {
                const code = Number(v) || 404;
                updateTraps((t) => {
                  t.status_code = code;
                });
              }}
            />
          </SimpleGrid>

          <Textarea
            label={
              <FieldLabel
                label="Never ban CIDRs"
                tip="Public IPs or CIDRs that trap hits never ban. Private, loopback, carrier-grade NAT, and trusted proxies are already excluded automatically."
              />
            }
            placeholder={'203.0.113.10/32\n198.51.100.0/24'}
            minRows={2}
            styles={{ input: { fontFamily: 'var(--mantine-font-family-monospace)' } }}
            value={(traps.never_ban ?? []).join('\n')}
            onChange={(e) => {
              const lines = splitLinesOrCommas(e.currentTarget.value);
              updateTraps((t) => {
                t.never_ban = lines;
              });
            }}
          />
        </Stack>
      </Card>
    </Stack>
  );
}
