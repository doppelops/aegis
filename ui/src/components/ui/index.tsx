import React from 'react';
import { Badge, Box, Group, Stack, Text, Tooltip } from '@mantine/core';

/**
 * Shared Console template primitives.
 * Use these across all pages instead of ad-hoc Card/Paper + inline styles.
 */

export interface SectionCardProps {
  title?: React.ReactNode;
  description?: React.ReactNode;
  rightSection?: React.ReactNode;
  footer?: React.ReactNode;
  flush?: boolean;
  plainHeader?: boolean;
  children: React.ReactNode;
  testId?: string;
}

export function SectionCard({
  title,
  description,
  rightSection,
  footer,
  flush = false,
  plainHeader = false,
  children,
  testId,
}: SectionCardProps) {
  const hasHeader = Boolean(title || description || rightSection);
  return (
    <section className="aegis-section" data-testid={testId}>
      {hasHeader && (
        <div className={`aegis-section-header${plainHeader ? ' aegis-section-header--plain' : ''}`}>
          <div className="aegis-section-heading">
            {title && (
              <Text fw={600} size="sm" lh={1.35}>
                {title}
              </Text>
            )}
            {description && (
              <Text size="xs" c="dimmed" mt={2} lh={1.45}>
                {description}
              </Text>
            )}
          </div>
          {rightSection && <Group gap="xs" wrap="wrap">{rightSection}</Group>}
        </div>
      )}
      <div className={`aegis-section-body${flush ? ' aegis-section-body--flush' : ''}`}>{children}</div>
      {footer && <div className="aegis-section-footer">{footer}</div>}
    </section>
  );
}

export function GroupHeading({ children }: { children: React.ReactNode }) {
  return <div className="aegis-eyebrow">{children}</div>;
}

export interface StatItem {
  key?: string;
  label: string;
  value: React.ReactNode;
  hint?: React.ReactNode;
  tone?: 'default' | 'teal' | 'blue' | 'yellow' | 'red' | 'dimmed';
  onClick?: () => void;
  active?: boolean;
  tooltip?: string;
  testId?: string;
  hintTestId?: string;
}

const TONE_COLOR: Record<NonNullable<StatItem['tone']>, string | undefined> = {
  default: undefined,
  teal: 'teal',
  blue: 'blue',
  yellow: 'yellow',
  red: 'red',
  dimmed: 'dimmed',
};

export function StatGrid({
  items,
  compact = false,
  nested = false,
}: {
  items: StatItem[];
  compact?: boolean;
  nested?: boolean;
}) {
  return (
    <div className={`aegis-stat-grid${compact ? ' aegis-stat-grid--compact' : ''}`}>
      {items.map((item, idx) => {
        const cls = [
          'aegis-stat-cell',
          nested ? 'aegis-stat-cell--nested' : '',
          item.onClick ? 'aegis-stat-cell--interactive' : '',
          item.active ? 'aegis-stat-cell--active' : '',
        ]
          .filter(Boolean)
          .join(' ');
        const cell = (
          <div
            key={item.key ?? item.label ?? idx}
            className={cls}
            onClick={item.onClick}
            role={item.onClick ? 'button' : undefined}
            tabIndex={item.onClick ? 0 : undefined}
            onKeyDown={
              item.onClick
                ? (e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      item.onClick?.();
                    }
                  }
                : undefined
            }
            data-testid={item.testId}
          >
            <div className="aegis-stat-label">{item.label}</div>
            <Text className={`aegis-stat-value${compact ? ' aegis-stat-value--sm' : ''}`} c={item.tone ? TONE_COLOR[item.tone] : undefined}>
              {item.value}
            </Text>
            {item.hint && (
              <div className="aegis-stat-hint" data-testid={item.hintTestId}>
                {item.hint}
              </div>
            )}
          </div>
        );
        return item.tooltip ? (
          <Tooltip key={item.key ?? item.label ?? idx} label={item.tooltip} withArrow multiline maw={300}>
            {cell}
          </Tooltip>
        ) : (
          cell
        );
      })}
    </div>
  );
}

export interface KeyValueItem {
  label: string;
  value: React.ReactNode;
  mono?: boolean;
}

export function KeyValueList({ items }: { items: KeyValueItem[] }) {
  return (
    <div className="aegis-kv-list">
      {items.map((item) => (
        <div key={item.label} className="aegis-kv-row">
          <Text size="xs" c="dimmed">
            {item.label}
          </Text>
          <Text size="xs" ff={item.mono ? 'monospace' : undefined} className="aegis-code-wrap">
            {item.value}
          </Text>
        </div>
      ))}
    </div>
  );
}

export function SettingRow({
  label,
  description,
  control,
  testId,
}: {
  label: React.ReactNode;
  description?: React.ReactNode;
  control: React.ReactNode;
  testId?: string;
}) {
  return (
    <div className="aegis-setting-row" data-testid={testId}>
      <div className="aegis-setting-copy">
        <Text size="sm" fw={500}>
          {label}
        </Text>
        {description && (
          <Text size="xs" c="dimmed" mt={2} lh={1.45}>
            {description}
          </Text>
        )}
      </div>
      <Box className="aegis-no-shrink">{control}</Box>
    </div>
  );
}

export type SemanticTone = 'allow' | 'challenge' | 'block' | 'tag' | 'enforce' | 'watch' | 'off' | 'active' | 'warn' | 'error' | 'neutral';

const SEMANTIC_STYLE: Record<SemanticTone, { color: string; variant: 'light' | 'default' | 'dot' }> = {
  allow: { color: 'teal', variant: 'light' },
  active: { color: 'teal', variant: 'light' },
  enforce: { color: 'teal', variant: 'light' },
  challenge: { color: 'yellow', variant: 'light' },
  warn: { color: 'yellow', variant: 'light' },
  block: { color: 'red', variant: 'light' },
  error: { color: 'red', variant: 'light' },
  watch: { color: 'blue', variant: 'light' },
  tag: { color: 'gray', variant: 'default' },
  off: { color: 'gray', variant: 'default' },
  neutral: { color: 'gray', variant: 'default' },
};

export function StatusBadge({
  tone,
  children,
  size = 'sm',
  tooltip,
}: {
  tone: SemanticTone;
  children: React.ReactNode;
  size?: 'xs' | 'sm';
  tooltip?: string;
}) {
  const s = SEMANTIC_STYLE[tone];
  const badge = (
    <Badge size={size} variant={s.variant} color={s.color} className={tooltip ? 'aegis-badge-help' : undefined}>
      {children}
    </Badge>
  );
  return tooltip ? (
    <Tooltip label={tooltip} withArrow multiline maw={300}>
      {badge}
    </Tooltip>
  ) : (
    badge
  );
}

export function EmptyState({
  title,
  description,
  action,
}: {
  title: string;
  description?: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="aegis-empty">
      <Stack gap={6} align="center">
        <Text size="sm" fw={500} c="dimmed">
          {title}
        </Text>
        {description && (
          <Text size="xs" c="dimmed" maw={460}>
            {description}
          </Text>
        )}
        {action && <Box mt={4}>{action}</Box>}
      </Stack>
    </div>
  );
}
