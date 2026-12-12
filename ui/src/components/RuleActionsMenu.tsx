import { ActionIcon, Button, Menu } from '@mantine/core';
import { IconShieldPlus } from '@tabler/icons-react';
import { RuleSubject, ruleActionsFor } from '../utils/ruleActions';
import type { RuleDraft } from '../utils/ruleBuilder';

interface Props extends RuleSubject {
  /** Opens the rule builder, filled in, on the profile the traffic's route uses. */
  onRule: (draft: RuleDraft) => void;
  disabled?: boolean;
  size?: 'sm' | 'md';
  /** A labelled button instead of the small icon (for a details panel). */
  asButton?: boolean;
}

/** "Rule..." menu: a ready-made rule for this traffic. Choosing one opens the guided builder to review and save. */
export function RuleActionsMenu({ onRule, disabled, size = 'sm', asButton, ...subject }: Props) {
  const actions = ruleActionsFor(subject);
  if (actions.length === 0) return null;
  return (
    <Menu shadow="md" width={290} position="bottom-end" withinPortal disabled={disabled}>
      <Menu.Target>
        {asButton ? (
          <Button size="xs" variant="light" disabled={disabled} leftSection={<IconShieldPlus size={14} />}>
            Rule...
          </Button>
        ) : (
          <ActionIcon
            size={size}
            variant="subtle"
            disabled={disabled}
            aria-label="Rule..."
            title={disabled ? 'Read-only mode' : 'Make a rule from this'}
            onClick={(e) => e.stopPropagation()}
          >
            <IconShieldPlus size={15} />
          </ActionIcon>
        )}
      </Menu.Target>
      <Menu.Dropdown onClick={(e) => e.stopPropagation()}>
        <Menu.Label>Make a rule from this</Menu.Label>
        {actions.map((a) => (
          <Menu.Item key={a.key} onClick={() => onRule(a.draft)}>
            {a.label}
          </Menu.Item>
        ))}
      </Menu.Dropdown>
    </Menu>
  );
}
