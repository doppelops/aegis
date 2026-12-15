import { useCallback, useEffect, useState } from 'react';
import { ActionIcon, Button, Menu, Portal } from '@mantine/core';
import { IconBan, IconBug, IconEye, IconFilter, IconGauge, IconShieldPlus } from '@tabler/icons-react';
import { RuleAction, RuleSubject, ThrottleTarget, ruleActionGroupsFor, throttleTargetFor } from '../utils/ruleActions';
import type { RuleDraft } from '../utils/ruleBuilder';

interface Props extends RuleSubject {
  /** Opens the rule builder, filled in, on the profile the traffic's route uses. */
  onRule: (draft: RuleDraft) => void;
  /** Optional immediate IP or subnet ban handler (duration such as "1h", "24h", "7d"). */
  onQuickBan?: (key: string, ttl?: string, scope?: 'ip' | 'prefix') => void;
  /** Optional crawler-throttling handler (shown when the crawler_throttle add-on is writable). */
  onThrottle?: (target: ThrottleTarget) => void;
  disabled?: boolean;
  size?: 'sm' | 'md';
  /** A labelled button instead of the small icon (for a details panel). */
  asButton?: boolean;
}

function pillText(a: RuleAction): string {
  if (a.tone === 'allow') return 'Allow';
  if (a.tone === 'challenge') return 'Challenge';
  if (a.tone === 'block') return 'Block';
  return a.label;
}

function pillClass(tone?: 'allow' | 'challenge' | 'block'): string {
  if (tone === 'allow') return 'aegis-ctx-pill aegis-ctx-pill--allow';
  if (tone === 'challenge') return 'aegis-ctx-pill aegis-ctx-pill--challenge';
  if (tone === 'block') return 'aegis-ctx-pill aegis-ctx-pill--block';
  return 'aegis-ctx-pill';
}

interface ActionBodyProps {
  subject: RuleSubject;
  canWrite: boolean;
  onClose?: () => void;
  onRule: (draft: RuleDraft) => void;
  onQuickBan?: (key: string, ttl?: string, scope?: 'ip' | 'prefix') => void;
  onThrottle?: (target: ThrottleTarget) => void;
  onInspect?: () => void;
  onTestRequest?: () => void;
  onFilterHost?: () => void;
  onFilterIP?: () => void;
  onFilterPrefix?: () => void;
  hostLabel?: string;
}

/** Shared compact action body used by both the right-click RowContextMenu and the row RuleActionsMenu dropdown. */
function ActionsBody({
  subject,
  canWrite,
  onClose,
  onRule,
  onQuickBan,
  onThrottle,
  onInspect,
  onTestRequest,
  onFilterHost,
  onFilterIP,
  onFilterPrefix,
  hostLabel,
}: ActionBodyProps) {
  const groups = ruleActionGroupsFor(subject);
  const throttleTarget = onThrottle ? throttleTargetFor(subject) : null;
  const hasQuick = Boolean((throttleTarget && onThrottle) || ((subject.ip || subject.prefix) && onQuickBan));
  const hasEventTools = Boolean(onInspect || onTestRequest || onFilterHost || onFilterIP || onFilterPrefix);

  const run = (fn: () => void) => {
    onClose?.();
    fn();
  };

  return (
    <>
      {hasQuick && (
        <>
          <div className="aegis-ctx-label">Quick actions</div>
          {throttleTarget && onThrottle && (
            <button
              type="button"
              role="menuitem"
              disabled={!canWrite}
              className="aegis-ctx-item"
              onClick={() => run(() => onThrottle(throttleTarget))}
            >
              <IconGauge size={14} /> Throttle {throttleTarget.label}...
            </button>
          )}
          {subject.ip && onQuickBan && (
            <div className="aegis-ctx-row">
              <span className="aegis-ctx-row-title" title={`Immediately ban ${subject.ip}`}>
                <IconBan size={13} style={{ verticalAlign: '-2px', marginRight: 6 }} />
                Ban IP now
              </span>
              <div className="aegis-ctx-pills">
                <button
                  type="button"
                  role="menuitem"
                  aria-label="Ban IP now (1h)"
                  title={`Ban ${subject.ip} for 1 hour`}
                  disabled={!canWrite}
                  className="aegis-ctx-pill aegis-ctx-pill--block"
                  onClick={() => run(() => onQuickBan(subject.ip!, '1h', 'ip'))}
                >
                  1h
                </button>
                <button
                  type="button"
                  role="menuitem"
                  aria-label="Ban IP now (24h)"
                  title={`Ban ${subject.ip} for 24 hours`}
                  disabled={!canWrite}
                  className="aegis-ctx-pill aegis-ctx-pill--block"
                  onClick={() => run(() => onQuickBan(subject.ip!, '24h', 'ip'))}
                >
                  24h
                </button>
              </div>
            </div>
          )}
          {subject.prefix && onQuickBan && (
            <div className="aegis-ctx-row">
              <span className="aegis-ctx-row-title" title={`Immediately ban subnet ${subject.prefix}`}>
                <IconBan size={13} style={{ verticalAlign: '-2px', marginRight: 6 }} />
                Ban subnet ({subject.prefix})
              </span>
              <div className="aegis-ctx-pills">
                {(['1h', '24h', '7d'] as const).map((ttl) => (
                  <button
                    key={ttl}
                    type="button"
                    role="menuitem"
                    aria-label={`Ban subnet ${subject.prefix} (${ttl})`}
                    title={`Ban ${subject.prefix} for ${ttl}`}
                    disabled={!canWrite}
                    className="aegis-ctx-pill aegis-ctx-pill--block"
                    onClick={() => run(() => onQuickBan(subject.prefix!, ttl, 'prefix'))}
                  >
                    {ttl}
                  </button>
                ))}
              </div>
            </div>
          )}
        </>
      )}

      {groups.length > 0 && (
        <>
          {hasQuick && <div className="aegis-ctx-divider" />}
          <div className="aegis-ctx-label">Create rule</div>
          {groups.map((g) => (
            <div key={g.group} className="aegis-ctx-row">
              <span className="aegis-ctx-row-title" title={g.group}>
                {g.group}
              </span>
              <div className="aegis-ctx-pills">
                {g.items.map((a) => (
                  <button
                    key={a.key}
                    type="button"
                    role="menuitem"
                    aria-label={a.label}
                    title={a.label}
                    disabled={!canWrite}
                    className={pillClass(a.tone)}
                    onClick={() => run(() => onRule(a.draft))}
                  >
                    {pillText(a)}
                  </button>
                ))}
              </div>
            </div>
          ))}
        </>
      )}

      {hasEventTools && (
        <>
          {(hasQuick || groups.length > 0) && <div className="aegis-ctx-divider" />}
          <div className="aegis-ctx-label">Event</div>
          {onInspect && (
            <button type="button" role="menuitem" className="aegis-ctx-item" onClick={() => run(onInspect)}>
              <IconEye size={14} /> Inspect details
            </button>
          )}
          {onTestRequest && (
            <button type="button" role="menuitem" className="aegis-ctx-item" onClick={() => run(onTestRequest)}>
              <IconBug size={14} /> Test in request simulator
            </button>
          )}
          {onFilterHost && hostLabel && (
            <button type="button" role="menuitem" className="aegis-ctx-item" onClick={() => run(onFilterHost)}>
              <IconFilter size={14} /> Filter by {hostLabel}
            </button>
          )}
          {onFilterIP && subject.ip && (
            <button type="button" role="menuitem" className="aegis-ctx-item" onClick={() => run(onFilterIP)}>
              <IconFilter size={14} /> Filter by IP ({subject.ip})
            </button>
          )}
          {onFilterPrefix && subject.prefix && (
            <button type="button" role="menuitem" className="aegis-ctx-item" onClick={() => run(onFilterPrefix)}>
              <IconFilter size={14} /> Filter by subnet ({subject.prefix})
            </button>
          )}
        </>
      )}
    </>
  );
}

/** "Rule..." menu: compact 1-click Allow / Challenge / Block rules, IP bans, and crawler throttling. */
export function RuleActionsMenu({ onRule, onQuickBan, onThrottle, disabled, size = 'sm', asButton, ...subject }: Props) {
  const [opened, setOpened] = useState(false);
  const groups = ruleActionGroupsFor(subject);
  const throttleTarget = onThrottle ? throttleTargetFor(subject) : null;
  if (groups.length === 0 && !throttleTarget) return null;

  return (
    <Menu opened={opened} onChange={setOpened} shadow="md" width={375} position="bottom-end" withinPortal disabled={disabled}>
      <Menu.Target>
        {asButton ? (
          <Button size="xs" variant="default" disabled={disabled} leftSection={<IconShieldPlus size={14} />}>
            Actions...
          </Button>
        ) : (
          <ActionIcon
            size={size}
            variant="subtle"
            disabled={disabled}
            aria-label="Rule..."
            title={disabled ? 'Read-only mode' : 'Allow, challenge, block, ban, or throttle this traffic'}
            onClick={(e) => e.stopPropagation()}
          >
            <IconShieldPlus size={15} />
          </ActionIcon>
        )}
      </Menu.Target>
      <Menu.Dropdown p={6} onClick={(e) => e.stopPropagation()}>
        <ActionsBody
          subject={subject}
          canWrite={!disabled}
          onClose={() => setOpened(false)}
          onRule={onRule}
          onQuickBan={onQuickBan}
          onThrottle={onThrottle}
        />
      </Menu.Dropdown>
    </Menu>
  );
}

export interface ContextMenuProps {
  x: number;
  y: number;
  subject: RuleSubject;
  canWrite: boolean;
  onClose: () => void;
  onRule: (draft: RuleDraft) => void;
  onQuickBan?: (key: string, ttl?: string, scope?: 'ip' | 'prefix') => void;
  onThrottle?: (target: ThrottleTarget) => void;
  onInspect?: () => void;
  onTestRequest?: () => void;
  onFilterHost?: () => void;
  onFilterIP?: () => void;
  onFilterPrefix?: () => void;
  hostLabel?: string;
}

/** Viewport-clamped right-click context menu for Events and Traffic & agents rows. */
export function RowContextMenu({
  x,
  y,
  subject,
  canWrite,
  onClose,
  onRule,
  onQuickBan,
  onThrottle,
  onInspect,
  onTestRequest,
  onFilterHost,
  onFilterIP,
  onFilterPrefix,
  hostLabel,
}: ContextMenuProps) {
  const [pos, setPos] = useState<{ left: number; top: number }>({
    left: Math.max(8, Math.min(x, window.innerWidth - 380)),
    top: Math.max(8, Math.min(y, window.innerHeight - 380)),
  });

  // Callback ref runs as soon as Mantine's Portal mounts the menu DOM node (unlike useLayoutEffect on a ref).
  const attachMenu = useCallback(
    (el: HTMLDivElement | null) => {
      if (!el) return;
      const rect = el.getBoundingClientRect();
      const pad = 10;
      let left = x;
      if (left + rect.width > window.innerWidth - pad) {
        left = x - rect.width;
      }
      left = Math.max(pad, Math.min(left, window.innerWidth - rect.width - pad));

      let top = y;
      if (top + rect.height > window.innerHeight - pad) {
        top = y - rect.height;
      }
      top = Math.max(pad, Math.min(top, window.innerHeight - rect.height - pad));

      setPos((prev) => (prev.left === left && prev.top === top ? prev : { left, top }));
    },
    [x, y],
  );

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);

  return (
    <Portal>
      <div
        className="aegis-ctx-backdrop"
        onClick={onClose}
        onContextMenu={(e) => {
          e.preventDefault();
          onClose();
        }}
      />
      <div
        ref={attachMenu}
        role="menu"
        aria-label="Row actions"
        className="aegis-ctx-menu"
        style={{ left: pos.left, top: pos.top }}
        onContextMenu={(e) => e.preventDefault()}
      >
        <ActionsBody
          subject={subject}
          canWrite={canWrite}
          onClose={onClose}
          onRule={onRule}
          onQuickBan={onQuickBan}
          onThrottle={onThrottle}
          onInspect={onInspect}
          onTestRequest={onTestRequest}
          onFilterHost={onFilterHost}
          onFilterIP={onFilterIP}
          onFilterPrefix={onFilterPrefix}
          hostLabel={hostLabel}
        />
      </div>
    </Portal>
  );
}
