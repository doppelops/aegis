import { useEffect, useState } from 'react';
import {
  Alert,
  Card,
  Code,
  Group,
  NumberInput,
  SegmentedControl,
  Select,
  SimpleGrid,
  Stack,
  Switch,
  Text,
  TextInput,
} from '@mantine/core';
import { IconAlertTriangle, IconLock } from '@tabler/icons-react';
import { AegisConfig, WAFConfig } from '../../api/configTypes';
import { FieldLabel } from '../../components/FieldLabel';

interface Props {
  draft: AegisConfig;
  onChange: (updater: (c: AegisConfig) => void) => void;
}

const defaultWAF = (): WAFConfig => ({
  enabled: false,
  mode: 'observe',
  paranoia_level: 1,
  request_body_limit: 32768,
});

const parseRuleIDs = (raw: string): number[] => {
  const seen = new Set<number>();
  for (const part of raw.split(/[\s,]+/)) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const n = Number.parseInt(trimmed, 10);
    if (Number.isInteger(n) && n > 0) seen.add(n);
  }
  return Array.from(seen);
};

export function WafPanel({ draft, onChange }: Props) {
  const waf: WAFConfig = { ...defaultWAF(), ...(draft.waf ?? {}) };
  const [exclInput, setExclInput] = useState((waf.exclude_rules ?? []).join(', '));

  const externalExcl = (draft.waf?.exclude_rules ?? []).join(', ');
  useEffect(() => {
    setExclInput(externalExcl);
  }, [externalExcl]);

  const updateWAF = (fn: (w: WAFConfig) => void) => {
    onChange((c) => {
      if (!c.waf) c.waf = defaultWAF();
      fn(c.waf);
    });
  };

  return (
    <Stack gap="md">
      <Card withBorder padding="md">
        <Stack gap="md">
          <Group justify="space-between" align="flex-start" wrap="wrap" gap="sm">
            <div>
              <Text fw={600}>Web application firewall (Coraza + OWASP CRS)</Text>
              <Text size="xs" c="dimmed">
                Checks forwarded requests against the OWASP Core Rule Set for SQL injection, cross-site scripting, and protocol attacks. Runs last in proxy mode only.
              </Text>
            </div>
            <Switch
              label={waf.enabled ? 'Enabled' : 'Disabled'}
              checked={waf.enabled}
              onChange={(e) => {
                const checked = e.currentTarget.checked;
                updateWAF((w) => {
                  w.enabled = checked;
                });
              }}
            />
          </Group>

          {waf.enabled && draft.server.mode === 'forward-auth' && (
            <Alert color="yellow" variant="light" icon={<IconAlertTriangle size={16} />} py="xs">
              Forward-auth mode does not receive request bodies, so the web firewall only runs in proxy mode.
            </Alert>
          )}

          {waf.enabled && (
            <>
              <Group justify="space-between" align="flex-end" wrap="wrap" gap="md">
                <div>
                  <Text size="xs" fw={500} mb={4}>
                    <FieldLabel
                      label="Firewall mode"
                      tip="Observe logs matches as shadow events without blocking. Enforce blocks matched requests (watch-only routes never block)."
                    />
                  </Text>
                  <SegmentedControl
                    value={waf.mode}
                    onChange={(v) =>
                      updateWAF((w) => {
                        w.mode = v as 'observe' | 'enforce';
                      })
                    }
                    data={[
                      { value: 'observe', label: 'Observe (log only)' },
                      { value: 'enforce', label: 'Enforce (block)' },
                    ]}
                    color={waf.mode === 'enforce' ? 'red' : 'yellow'}
                  />
                </div>
                <Text size="xs" c="dimmed" maw={460}>
                  By default OWASP CRS blocks <Code>PUT</Code>, <Code>PATCH</Code>, and <Code>DELETE</Code> (rule <Code>911100</Code>). Start in Observe or exclude <Code>911100</Code> for APIs.
                </Text>
              </Group>

              <SimpleGrid cols={{ base: 1, sm: 3 }} spacing="md">
                <Select
                  label={
                    <FieldLabel
                      label="Paranoia level"
                      tip="OWASP CRS sensitivity (1 to 4). Level 1 avoids most false positives; higher levels check stricter patterns."
                    />
                  }
                  data={[
                    { value: '1', label: 'Level 1 - Standard' },
                    { value: '2', label: 'Level 2 - Moderate' },
                    { value: '3', label: 'Level 3 - Strict' },
                    { value: '4', label: 'Level 4 - Paranoid' },
                  ]}
                  value={String(waf.paranoia_level || 1)}
                  allowDeselect={false}
                  onChange={(v) => {
                    const n = v ? Number.parseInt(v, 10) : 1;
                    updateWAF((w) => {
                      w.paranoia_level = n;
                    });
                  }}
                />

                <NumberInput
                  label={
                    <FieldLabel
                      label="Body inspection limit (bytes)"
                      tip="Maximum request body bytes inspected in memory (0 to 10485760, default 32768). Larger uploads still pass through whole; 0 checks headers only."
                    />
                  }
                  min={0}
                  max={10485760}
                  step={4096}
                  value={waf.request_body_limit ?? 32768}
                  onChange={(v) =>
                    typeof v === 'number' &&
                    updateWAF((w) => {
                      w.request_body_limit = v;
                    })
                  }
                />

                <TextInput
                  label={
                    <FieldLabel
                      label="Exclude rule IDs"
                      tip="Comma-separated OWASP CRS rule IDs to skip globally (for example 911100 to permit PUT/PATCH/DELETE)."
                    />
                  }
                  placeholder="911100"
                  value={exclInput}
                  onChange={(e) => {
                    const raw = e.currentTarget.value;
                    setExclInput(raw);
                    updateWAF((w) => {
                      w.exclude_rules = parseRuleIDs(raw);
                    });
                  }}
                />
              </SimpleGrid>

              <TextInput
                label={
                  <FieldLabel
                    label="Custom SecLang rules file"
                    tip="Optional server-local SecLang rules loaded before the Core Rule Set. Set waf.rules_file in aegis.yaml on the server."
                  />
                }
                value={waf.rules_file || '(not set)'}
                readOnly
                disabled
                rightSection={<IconLock size={14} />}
                description="Change in aegis.yaml on the server"
              />
            </>
          )}
        </Stack>
      </Card>
    </Stack>
  );
}
