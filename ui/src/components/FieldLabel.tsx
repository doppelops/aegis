import { Group, Tooltip } from '@mantine/core';
import { IconInfoCircle } from '@tabler/icons-react';

interface FieldLabelProps {
  label: string;
  tip: string;
}

export function FieldLabel({ label, tip }: FieldLabelProps) {
  return (
    <Group gap={4} display="inline-flex" align="center" wrap="nowrap">
      <span>{label}</span>
      <Tooltip
        label={tip}
        multiline
        maw={280}
        withArrow
        events={{ hover: true, focus: true, touch: true }}
      >
        <span
          tabIndex={0}
          role="img"
          aria-label={tip}
          onClick={(e) => e.preventDefault()}
          style={{
            display: 'inline-flex',
            alignItems: 'center',
            color: 'var(--mantine-color-dimmed)',
            cursor: 'help',
            verticalAlign: 'middle',
          }}
        >
          <IconInfoCircle size={14} />
        </span>
      </Tooltip>
    </Group>
  );
}
