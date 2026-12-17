import type { AegisEvent } from '../api/client';
import { isWatchedEvent } from './outcome';

/** A By-entity parent row: the group's newest event, with what the group holds. */
export interface EventGroupInfo {
  key: string;
  label: string;
  count: number;
  /** Distinct client IPs in the group. */
  ips: number;
  /** The event with the worst outcome (Blocked > Challenged > anything else). */
  worst: AegisEvent;
  expanded: boolean;
}

/** An Events grid row: an event, a group's parent row (_group), or an event under one (_parent). */
export type EventRow = AegisEvent & { _group?: EventGroupInfo; _parent?: string };

export type EventsView = 'flat' | 'entity';

/** The entity an event belongs to; events from before entities fall back to their IP. */
export function entityKey(ev: AegisEvent): string {
  return ev.entity_id || (ev.client_ip ? `visitor:${ev.client_ip}` : `kind:${ev.kind}`);
}

export function entityName(ev: AegisEvent): string {
  return ev.entity_label || ev.entity_id || ev.client_ip || ev.kind;
}

/** How bad an outcome is: Blocked (3) > Challenged (2) > Watched (1) > Allowed (0). */
export function outcomeRank(ev: AegisEvent): number {
  if (ev.kind === 'firewall.drop' || ev.kind === 'challenge.failed') return 3;
  if (ev.kind === 'request.denied') return ev.mode === 'shadow' ? 1 : 3;
  if (ev.kind === 'challenge.issued') return 2;
  return isWatchedEvent(ev) ? 1 : 0;
}

/**
 * A request let through by an Allow rule (an allowed event's reason is "policy:<rule id>" only when
 * a rule allowed it, such as an analytics endpoint), with nothing notable on it: the routine traffic
 * "Hide allow-rule traffic" hides.
 */
export function isRoutineAllow(ev: AegisEvent): boolean {
  return ev.kind === 'request.allowed' && (ev.reason ?? '').startsWith('policy:') && !isWatchedEvent(ev);
}

/**
 * Rolls events (newest first) up into one parent row per entity, in order of each entity's newest
 * event. A group with one event stays a plain row; an expanded group lists its events under it.
 */
export function groupByEntity(events: AegisEvent[], expanded: ReadonlySet<string>): EventRow[] {
  const groups = new Map<string, AegisEvent[]>();
  for (const ev of events) {
    const k = entityKey(ev);
    const list = groups.get(k);
    if (list) list.push(ev);
    else groups.set(k, [ev]);
  }
  const rows: EventRow[] = [];
  for (const [key, list] of groups) {
    if (list.length === 1) {
      rows.push(list[0]);
      continue;
    }
    const worst = list.reduce((a, b) => (outcomeRank(b) > outcomeRank(a) ? b : a));
    const open = expanded.has(key);
    const info: EventGroupInfo = {
      key,
      label: entityName(list[0]),
      count: list.length,
      ips: new Set(list.map((e) => e.client_ip ?? '')).size,
      worst,
      expanded: open,
    };
    rows.push({ ...list[0], _group: info });
    if (open) rows.push(...list.map((e) => ({ ...e, _parent: key })));
  }
  return rows;
}

/** The grid's grouping hook: parents keep their children right under them whatever the sort. */
export function eventRowGroup(row: EventRow): { key: string; child: boolean } | undefined {
  if (row._group) return { key: row._group.key, child: false };
  if (row._parent) return { key: row._parent, child: true };
  return undefined;
}
