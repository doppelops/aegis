import { ReactNode } from 'react';
import { Alert, Badge, Button, Group, Stack, Text, Title, Tooltip } from '@mantine/core';
import { IconCheck, IconDeviceFloppy, IconRotateClockwise } from '@tabler/icons-react';

interface PageHeaderProps {
  title: string;
  description: string;
  rightSection?: ReactNode;
}

export function PageHeader({ title, description, rightSection }: PageHeaderProps) {
  return (
    <Group justify="space-between" align="flex-start" wrap="wrap" gap="sm">
      <div>
        <Title order={2} size="h3" lh={1.25} className="aegis-page-title">
          {title}
        </Title>
        <Text size="sm" c="dimmed" mt={2}>
          {description}
        </Text>
      </div>
      {rightSection}
    </Group>
  );
}

interface ConfigHeaderProps {
  title: string;
  description: string;
  dirty: boolean;
  canApply: boolean;
  canValidate?: boolean;
  saving: boolean;
  onValidate: () => void;
  onSave: () => void;
  onDiscard: () => void;
  extra?: ReactNode;
}

export function ConfigPageHeader({
  title,
  description,
  dirty,
  canApply,
  canValidate = true,
  saving,
  onValidate,
  onSave,
  onDiscard,
  extra,
}: ConfigHeaderProps) {
  return (
    <Stack gap="sm">
      <PageHeader
        title={title}
        description={description}
        rightSection={
          <Group gap="xs" wrap="wrap">
            {extra}
            {dirty && (
              <>
                <Badge color="yellow" variant="light" size="sm">
                  Unsaved changes
                </Badge>
                <Tooltip label="Reset all unsaved changes back to live config" withArrow>
                  <Button
                    variant="subtle"
                    color="gray"
                    size="sm"
                    disabled={saving}
                    leftSection={<IconRotateClockwise size={15} />}
                    onClick={onDiscard}
                  >
                    Discard
                  </Button>
                </Tooltip>
              </>
            )}
            <Tooltip
              label="Read-only session: validating config requires admin role"
              disabled={canValidate}
              withArrow
            >
              <span>
                <Button
                  variant="default"
                  size="sm"
                  loading={saving}
                  disabled={!canValidate}
                  leftSection={<IconCheck size={15} />}
                  onClick={onValidate}
                >
                  Validate
                </Button>
              </span>
            </Tooltip>
            <Tooltip
              label="Read-only mode: set server.admin.writable to true to apply live"
              disabled={canApply}
              withArrow
            >
              <span>
                <Button
                  size="sm"
                  loading={saving}
                  disabled={!canApply}
                  leftSection={<IconDeviceFloppy size={15} />}
                  onClick={onSave}
                >
                  Save &amp; Apply
                </Button>
              </span>
            </Tooltip>
          </Group>
        }
      />
      {!canApply && (
        <Alert color="yellow" variant="light" py="xs">
          Live apply is disabled on this node (<Text span ff="monospace" size="xs">server.admin.writable: false</Text>). You can still validate drafts.
        </Alert>
      )}
    </Stack>
  );
}
