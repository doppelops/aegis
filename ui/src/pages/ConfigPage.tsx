import { useEffect, useState } from 'react';
import {
  Alert,
  Button,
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
import { SectionCard, StatusBadge } from '../components/ui';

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
    <div className="aegis-page">
      <PageHeader
        title="Raw YAML"
        description="Edit the live configuration directly. Secrets, TLS files, and local file paths remain server-only in aegis.yaml."
        rightSection={
          <Group gap="xs">
            <StatusBadge tone={configWritable ? 'active' : 'off'}>
              {configWritable ? 'Live apply enabled' : 'Dry-run only'}
            </StatusBadge>
            <CopyButton value={yamlDraft}>
              {({ copied, copy }) => (
                <Button size="xs" variant="default" leftSection={copied ? <IconCheck size={14} /> : <IconCopy size={14} />} onClick={copy}>
                  {copied ? 'Copied' : 'Copy YAML'}
                </Button>
              )}
            </CopyButton>
            <Button size="xs" variant="default" leftSection={<IconRefresh size={14} />} onClick={() => void onReload()}>
              Reset to live
            </Button>
          </Group>
        }
      />

      {hasFormDraftChanges && (
        <Alert color="yellow" variant="light" py="xs">
          You have unsaved form changes on other pages. Applying YAML here replaces them with the text below.
        </Alert>
      )}

      <SectionCard
        title="Live configuration (aegis.yaml)"
        footer={
          <>
            <Text size="xs" c="dimmed">
              Validate checks syntax and rules without reloading.
            </Text>
            <Group gap="xs">
              <Button variant="default" size="xs" loading={validating} disabled={!canValidate || !yamlDraft.trim()} onClick={handleValidate}>
                Validate
              </Button>
              <Button
                size="xs"
                leftSection={<IconUpload size={14} />}
                loading={applying}
                disabled={!configWritable || !yamlDraft.trim()}
                onClick={handleApply}
              >
                Apply YAML
              </Button>
            </Group>
          </>
        }
      >
        <Stack gap="sm">
          <Textarea
            minRows={20}
            autosize
            maxRows={34}
            styles={{ input: { fontFamily: 'var(--mantine-font-family-monospace)', fontSize: 13 } }}
            value={yamlDraft}
            onChange={(e) => setYamlDraft(e.currentTarget.value)}
          />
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
      </SectionCard>
    </div>
  );
}
