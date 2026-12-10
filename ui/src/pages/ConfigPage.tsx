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
} from '@mantine/core';
import { notifications } from '@mantine/notifications';
import { IconCheck, IconCopy, IconRefresh, IconUpload } from '@tabler/icons-react';
import { api, ValidateConfigResponse } from '../api/client';
import { AegisConfig, configToYAML } from '../api/configTypes';
import { PageHeader } from '../components/PageHeader';

interface Props {
  cfg: AegisConfig | null;
  hasFormDraftChanges: boolean;
  configWritable: boolean;
  canValidate?: boolean;
  onReload: () => Promise<void>;
}

export function ConfigPage({ cfg, hasFormDraftChanges, configWritable, canValidate = true, onReload }: Props) {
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
        title: 'Config applied',
        message: res.warnings?.length ? `Applied with ${res.warnings.length} warning(s)` : 'Aegis reloaded cleanly.',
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
      <PageHeader
        title="Raw YAML"
        description="Loaded from the live config. Secret sources, secret destinations, TLS files, and local file paths can only be changed in aegis.yaml on the server."
        rightSection={
          <Group gap="xs">
            <Badge color={configWritable ? 'teal' : 'gray'} variant="light">
              {configWritable ? 'Live apply enabled' : 'Dry-run only'}
            </Badge>
            <CopyButton value={yamlDraft}>
              {({ copied, copy }) => (
                <Button size="xs" variant="default" leftSection={copied ? <IconCheck size={14} /> : <IconCopy size={14} />} onClick={copy}>
                  {copied ? 'Copied' : 'Copy YAML'}
                </Button>
              )}
            </CopyButton>
            <Button size="xs" variant="light" leftSection={<IconRefresh size={14} />} onClick={() => void onReload()}>
              Reset to live
            </Button>
          </Group>
        }
      />

      {hasFormDraftChanges && (
        <Alert color="yellow" variant="light" py="xs">
          You have unsaved form changes on other tabs. This editor shows the active live config; applying here replaces it.
        </Alert>
      )}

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
            <Button variant="light" loading={validating} disabled={!canValidate || !yamlDraft.trim()} onClick={handleValidate}>
              Validate
            </Button>
            <Button
              color="teal"
              leftSection={<IconUpload size={14} />}
              loading={applying}
              disabled={!configWritable || !yamlDraft.trim()}
              onClick={handleApply}
            >
              Apply YAML
            </Button>
          </Group>
          {validation && (
            <Alert
              color={!validation.valid ? 'red' : validation.warnings?.length ? 'yellow' : 'teal'}
              title={!validation.valid ? 'Validation failed' : validation.warnings?.length ? 'Valid, with warnings' : 'Config valid'}
            >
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
                <Text size="sm">No errors or warnings.</Text>
              )}
            </Alert>
          )}
        </Stack>
      </Card>
    </Stack>
  );
}
