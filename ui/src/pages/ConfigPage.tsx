import { useEffect, useState } from 'react';
import {
  Alert,
  Badge,
  Button,
  Card,
  CopyButton,
  Group,
  Stack,
  Text,
  Textarea,
  Title,
} from '@mantine/core';
import { notifications } from '@mantine/notifications';
import { IconCheck, IconCopy, IconRefresh, IconUpload } from '@tabler/icons-react';
import { api, ValidateConfigResponse } from '../api/client';
import { AegisConfig, configToYAML } from '../api/configTypes';

interface Props {
  cfg: AegisConfig | null;
  configWritable: boolean;
  onReload: () => Promise<void>;
}

export function ConfigPage({ cfg, configWritable, onReload }: Props) {
  const [yamlDraft, setYamlDraft] = useState('');
  const [validation, setValidation] = useState<ValidateConfigResponse | null>(null);
  const [validating, setValidating] = useState(false);
  const [applying, setApplying] = useState(false);

  useEffect(() => {
    if (cfg) {
      setYamlDraft(configToYAML(cfg));
    }
  }, [cfg]);

  const handleValidate = async () => {
    setValidating(true);
    setValidation(null);
    try {
      const res = await api.validateConfig(yamlDraft);
      setValidation(res);
    } catch (err) {
      setValidation({ valid: false, error: err instanceof Error ? err.message : String(err) });
    } finally {
      setValidating(false);
    }
  };

  const handleApply = async () => {
    setApplying(true);
    try {
      const res = await api.applyConfig(yamlDraft);
      notifications.show({
        color: 'teal',
        title: 'Configuration Applied',
        message: res.warnings?.length ? `Applied with ${res.warnings.length} warning(s)` : 'Reloaded atomically.',
      });
      setValidation({ valid: true, warnings: res.warnings });
      await onReload();
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setValidation({ valid: false, error: msg });
      notifications.show({ color: 'red', title: 'Apply rejected', message: msg });
    } finally {
      setApplying(false);
    }
  };

  return (
    <Stack gap="md">
      <Group justify="space-between" align="center" wrap="wrap">
        <div>
          <Title order={2}>Raw YAML (Advanced)</Title>
          <Text size="sm" c="dimmed">
            Pre-loaded from active config; redacted secret paths are preserved automatically server-side on Apply
          </Text>
        </div>
        <Group gap="xs">
          <Badge color={configWritable ? 'teal' : 'gray'} variant="light">
            {configWritable ? 'Atomic Apply Enabled' : 'Dry-Run Only'}
          </Badge>
          <CopyButton value={yamlDraft}>
            {({ copied, copy }) => (
              <Button size="xs" variant="default" leftSection={copied ? <IconCheck size={14} /> : <IconCopy size={14} />} onClick={copy}>
                {copied ? 'Copied' : 'Copy YAML'}
              </Button>
            )}
          </CopyButton>
          <Button size="xs" variant="light" leftSection={<IconRefresh size={14} />} onClick={() => void onReload()}>
            Reset to Live
          </Button>
        </Group>
      </Group>

      <Card withBorder padding="md">
        <Stack gap="sm">
          <Textarea
            minRows={20}
            autosize
            maxRows={34}
            styles={{ input: { fontFamily: 'var(--mantine-font-family-monospace)', fontSize: 13 } }}
            value={yamlDraft}
            onChange={(e) => setYamlDraft(e.currentTarget.value)}
          />
          <Group justify="flex-end">
            <Button variant="light" loading={validating} disabled={!yamlDraft.trim()} onClick={handleValidate}>
              Dry-Run Validate
            </Button>
            <Button
              color="teal"
              leftSection={<IconUpload size={14} />}
              loading={applying}
              disabled={!configWritable || !yamlDraft.trim()}
              onClick={handleApply}
            >
              Apply Atomically
            </Button>
          </Group>
          {validation && (
            <Alert color={validation.valid ? 'teal' : 'red'} title={validation.valid ? 'Configuration Valid' : 'Validation Failed'}>
              {validation.error && <Text size="sm">{validation.error}</Text>}
              {validation.warnings && validation.warnings.length > 0 && (
                <Stack gap={4} mt="xs">
                  {validation.warnings.map((w, i) => (
                    <Text key={i} size="xs">
                      • {w}
                    </Text>
                  ))}
                </Stack>
              )}
              {validation.valid && (!validation.warnings || validation.warnings.length === 0) && (
                <Text size="sm">Zero errors and zero restart-only warnings.</Text>
              )}
            </Alert>
          )}
        </Stack>
      </Card>
    </Stack>
  );
}
