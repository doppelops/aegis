import { useCallback, useEffect, useState } from 'react';
import { ActionIcon, Button, Menu, Portal, SegmentedControl, TextInput } from '@mantine/core';
import { IconBug, IconEye, IconFilter, IconGauge, IconShieldPlus } from '@tabler/icons-react';
import { RuleSubject, ThrottleTarget, throttleTargetFor } from '../utils/ruleActions';
import type { Outcome, RuleDraft } from '../utils/ruleBuilder';
import { ACTION_LABELS, canAllow, DecisionAction, DecisionTarget, decisionTargetsFor, DURATIONS } from '../utils/decisions';

/** A Block, Challenge or Allow the operator picked: a stored decision ("" ttl: permanent). */
export interface DecisionRequest {
  scope: string;
  key: string;
  action: DecisionAction;
  ttl: string;
  reason: string;
}

interface Props extends RuleSubject {
  /** Opens the rule builder, filled in, on the profile the traffic's route uses. */
  onRule: (draft: RuleDraft) => void;
  /** Stores a temporary (or, for targets no rule can match, permanent) Block, Challenge or Allow. */
  onDecide?: (d: DecisionRequest) => void;
  /** Optional crawler-throttling handler (shown when the crawler_throttle add-on is writable). */
  onThrottle?: (target: ThrottleTarget) => void;
  disabled?: boolean;
  size?: 'sm' | 'md';
  /** A labelled button instead of the small icon (for a details panel). */
  asButton?: boolean;
}

const ACTIONS: DecisionAction[] = ['allow', 'pow', 'deny'];
const OUTCOMES: Record<DecisionAction, Outcome> = { allow: 'allow', pow: 'challenge', deny: 'block' };
const PILL_CLASS: Record<DecisionAction, string> = {
  allow: 'aegis-ctx-pill aegis-ctx-pill--allow',
  pow: 'aegis-ctx-pill aegis-ctx-pill--challenge',
  deny: 'aegis-ctx-pill aegis-ctx-pill--block',
};
const TTL_KEY = 'aegis.ctx.ttl';

function storedTTL(): string {
  try {
    const v = window.localStorage.getItem(TTL_KEY) ?? '';
    return DURATIONS.some((d) => d.value === v) ? v : '';
  } catch {
    return '';
  }
}

/** Why an action pill is off, or "" when it can be used. */
function pillProblem(t: DecisionTarget, action: DecisionAction, ttl: string, value: string, canWrite: boolean): string {
  if (!canWrite) return 'Read-only mode';
  if (!value) return 'Enter a value';
  const asRule = !ttl && t.ruleType;
  if (asRule) return '';
  if (!t.scope) return 'A path can only be matched by a rule: pick Permanent';
  if (action === 'allow' && !canAllow(t.scope)) return 'Anyone can send this, so allowing it for a set time would let anyone through: pick Permanent for a rule';
  if (t.scope === 'ua' && (value.length < 3 || value.length > 64)) return 'Shorten this to the part that names the bot (3 to 64 characters)';
  return '';
}

interface ActionBodyProps {
  subject: RuleSubject;
  canWrite: boolean;
  onClose?: () => void;
  onRule: (draft: RuleDraft) => void;
  onDecide?: (d: DecisionRequest) => void;
  onThrottle?: (target: ThrottleTarget) => void;
  onInspect?: () => void;
  onTestRequest?: () => void;
  onFilterHost?: () => void;
  onFilterIP?: () => void;
  onFilterPrefix?: () => void;
  onFilterHeaderFP?: () => void;
  onFilterASN?: () => void;
  onFilterEntity?: () => void;
  hostLabel?: string;
}

/** Shared compact action body used by both the right-click RowContextMenu and the row RuleActionsMenu dropdown. */
function ActionsBody({ subject, canWrite, onClose, onRule, onDecide, onThrottle, ...tools }: ActionBodyProps) {
  const targets = decisionTargetsFor(subject).filter((t) => t.ruleType || onDecide);
  const throttleTarget = onThrottle ? throttleTargetFor(subject) : null;
  const [ttl, setTTL] = useState(storedTTL);
  const [edits, setEdits] = useState<Record<string, string>>({});
  const durationLabel = DURATIONS.find((d) => d.value === ttl)?.label.toLowerCase() ?? ttl;

  const run = (fn: () => void) => {
    onClose?.();
    fn();
  };
  const pickTTL = (v: string) => {
    setTTL(v);
    try {
      window.localStorage.setItem(TTL_KEY, v);
    } catch {
      /* private mode: the choice just is not remembered */
    }
  };
  const act = (t: DecisionTarget, action: DecisionAction, value: string) => {
    if (!ttl && t.ruleType) {
      onRule({ conditions: [{ type: t.ruleType, value }], keepCrawlers: t.ruleType !== 'ip' && action !== 'allow', outcome: OUTCOMES[action], mode: '' });
      return;
    }
    onDecide?.({ scope: t.scope!, key: value, action, ttl, reason: `console: ${ACTION_LABELS[action].toLowerCase()} ${t.noun}${ttl ? ` for ${durationLabel}` : ''}` });
  };

  return (
    <>
      {throttleTarget && onThrottle && (
        <button type="button" role="menuitem" disabled={!canWrite} className="aegis-ctx-item" onClick={() => run(() => onThrottle(throttleTarget))}>
          <IconGauge size={14} /> Throttle {throttleTarget.label}...
        </button>
      )}

      {targets.length > 0 && (
        <>
          {throttleTarget && onThrottle && <div className="aegis-ctx-divider" />}
          <div className="aegis-ctx-label">Allow, challenge or block for</div>
          <SegmentedControl
            size="xs"
            fullWidth
            mx={4}
            mb={4}
            aria-label="How long"
            value={ttl}
            onChange={pickTTL}
            data={DURATIONS.map((d) => ({ value: d.value, label: d.label.replace(' hours', 'h').replace(' hour', 'h').replace(' days', 'd') }))}
          />
          {targets.map((t) => {
            const value = (edits[t.id] ?? t.value).trim();
            return (
              <div key={t.id} className="aegis-ctx-row" data-testid={`ctx-target-${t.id}`}>
                <div style={{ minWidth: 0, flex: 1 }}>
                  <span className="aegis-ctx-row-title" title={`${t.title}${t.editable ? '' : ` ${t.value}`}`}>
                    {t.title}
                  </span>
                  {t.editable && (
                    <TextInput
                      size="xs"
                      mt={2}
                      aria-label={`${t.title} value`}
                      value={edits[t.id] ?? t.value}
                      onChange={(e) => {
                        const v = e.currentTarget.value;
                        setEdits((prev) => ({ ...prev, [t.id]: v }));
                      }}
                      onKeyDown={(e) => {
                        // Keep typing (and Space) inside the field instead of moving the menu's focus.
                        if (e.key !== 'Escape') e.stopPropagation();
                      }}
                    />
                  )}
                </div>
                <div className="aegis-ctx-pills">
                  {ACTIONS.map((a) => {
                    const problem = pillProblem(t, a, ttl, value, canWrite);
                    const name = `${ACTION_LABELS[a]} ${t.noun}${ttl ? ` for ${durationLabel}` : ''}`;
                    return (
                      <button
                        key={a}
                        type="button"
                        role="menuitem"
                        aria-label={name}
                        title={problem || name}
                        disabled={problem !== ''}
                        className={PILL_CLASS[a]}
                        onClick={() => run(() => act(t, a, value))}
                      >
                        {ACTION_LABELS[a]}
                      </button>
                    );
                  })}
                </div>
              </div>
            );
          })}
        </>
      )}

      <EventTools subject={subject} run={run} hasAbove={targets.length > 0 || Boolean(throttleTarget)} {...tools} />
    </>
  );
}

type EventToolsProps = Omit<ActionBodyProps, 'canWrite' | 'onClose' | 'onRule' | 'onDecide' | 'onThrottle'> & { run: (fn: () => void) => void; hasAbove: boolean };

function EventTools({ subject, run, hasAbove, onInspect, onTestRequest, onFilterHost, onFilterIP, onFilterPrefix, onFilterHeaderFP, onFilterASN, onFilterEntity, hostLabel }: EventToolsProps) {
  const filters: [string, (() => void) | undefined][] = [
    [`Filter by ${subject.entityLabel ?? 'entity'}`, subject.entityId ? onFilterEntity : undefined],
    [`Filter by ${hostLabel}`, hostLabel ? onFilterHost : undefined],
    [`Filter by IP (${subject.ip})`, subject.ip ? onFilterIP : undefined],
    [`Filter by subnet (${subject.prefix})`, subject.prefix ? onFilterPrefix : undefined],
    [`Filter by network (AS${subject.asn})`, subject.asn ? onFilterASN : undefined],
    [`Filter by header FP (${subject.headerFP})`, subject.headerFP ? onFilterHeaderFP : undefined],
  ];
  const shown = filters.filter(([, fn]) => fn);
  if (!onInspect && !onTestRequest && shown.length === 0) return null;
  return (
    <>
      {hasAbove && <div className="aegis-ctx-divider" />}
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
      {shown.map(([label, fn]) => (
        <button key={label} type="button" role="menuitem" className="aegis-ctx-item" onClick={() => run(fn!)}>
          <IconFilter size={14} /> {label}
        </button>
      ))}
    </>
  );
}

/** "Rule..." menu: compact 1-click Allow / Challenge / Block rules, IP bans, and crawler throttling. */
export function RuleActionsMenu({ onRule, onDecide, onThrottle, disabled, size = 'sm', asButton, ...subject }: Props) {
  const [opened, setOpened] = useState(false);
  const hasTargets = decisionTargetsFor(subject).some((t) => t.ruleType || onDecide);
  const throttleTarget = onThrottle ? throttleTargetFor(subject) : null;
  if (!hasTargets && !throttleTarget) return null;

  return (
    <Menu opened={opened} onChange={setOpened} shadow="md" width={400} position="bottom-end" withinPortal disabled={disabled}>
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
          onDecide={onDecide}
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
  onDecide?: (d: DecisionRequest) => void;
  onThrottle?: (target: ThrottleTarget) => void;
  onInspect?: () => void;
  onTestRequest?: () => void;
  onFilterHost?: () => void;
  onFilterIP?: () => void;
  onFilterPrefix?: () => void;
  onFilterHeaderFP?: () => void;
  onFilterASN?: () => void;
  onFilterEntity?: () => void;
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
  ...rest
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
        <ActionsBody subject={subject} canWrite={canWrite} onClose={onClose} onRule={onRule} {...rest} />
      </div>
    </Portal>
  );
}
