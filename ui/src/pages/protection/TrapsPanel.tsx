import {
  Alert,
  Code,
  SegmentedControl,
  Select,
  SimpleGrid,
  Stack,
  Switch,
  Text,
  Textarea,
  TextInput,
} from '@mantine/core';
import { IconAlertTriangle } from '@tabler/icons-react';
import { AegisConfig, TrapsConfig } from '../../api/configTypes';
import { FieldLabel } from '../../components/FieldLabel';
import { SectionCard, SettingRow } from '../../components/ui';

interface Props {
  draft: AegisConfig;
  onChange: (updater: (c: AegisConfig) => void) => void;
}

const TRAP_PRESETS = [
  {
    id: 'wordpress',
    label: 'WordPress scanner paths',
    desc: 'Catches /wp-login.php, /xmlrpc.php, /wp-admin/*, and /wp-includes/*. Do not enable on a real WordPress site.',
  },
  {
    id: 'dotfiles',
    label: 'Hidden files & secrets',
    desc: 'Catches /.env, /.git/*, /.svn/*, /.htaccess, and /.DS_Store.',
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
    <div className="aegis-page">
      <Alert color="yellow" variant="light" icon={<IconAlertTriangle size={18} />} title="Before turning trap paths on">
        <Text size="xs">
          Never enable WordPress trap paths on a real WordPress site. Add your own public IP to <Code>Never ban IPs</Code> below before testing so
          you do not lock yourself out.
        </Text>
      </Alert>

      <SectionCard
        title="Trap paths"
        description="Blocks and optionally auto-bans scanners that request fake or sensitive URLs (proxy mode only; watch-only routes log without blocking)."
        rightSection={
          <Switch
            label={traps.enabled ? 'On' : 'Off'}
            checked={Boolean(traps.enabled)}
            onChange={(e) => {
              const v = e.currentTarget.checked;
              updateTraps((t) => {
                t.enabled = v;
              });
            }}
          />
        }
      >
        <Stack gap="md">
          <div className="aegis-setting-list">
            {TRAP_PRESETS.map((p) => {
              const checked = activePresets.includes(p.id);
              return (
                <SettingRow
                  key={p.id}
                  label={p.label}
                  description={p.desc}
                  control={<Switch aria-label={p.label} checked={checked} onChange={(e) => togglePreset(p.id, e.currentTarget.checked)} />}
                />
              );
            })}
          </div>

          <Textarea
            label={
              <FieldLabel
                label="Custom trap paths"
                tip="Exact paths (such as /backup.sql) or /prefix/* wildcards, one per line. Each path must start with /."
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
                  label="When triggered"
                  tip="Ban IP rejects the request and bans the IP for the duration below. Block only rejects that single request."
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
                  { value: 'deny', label: 'Block only' },
                ]}
              />
            </div>

            <TextInput
              label={<FieldLabel label="Ban duration" tip="How long an automatic trap ban lasts (1m to 720h, default 24h)." />}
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
              label={<FieldLabel label="HTTP status returned" tip="Status code sent back when a trap path is hit." />}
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
                label="Never ban IPs / CIDRs"
                tip="Public IPs or CIDR ranges that trap hits will never ban. Local/private IPs and trusted proxies are already excluded."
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
      </SectionCard>
    </div>
  );
}
