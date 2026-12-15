import type { AegisEvent } from '../api/client';

// What happened to a request, in the Console's plain words. These follow the same rules as the
// `outcome` filter of GET /api/v1/events and the Overview cards, so a number on Overview and the list
// behind it agree.

export type OutcomeFilter = 'all' | 'stopped' | 'challenged' | 'blocked' | 'dropped' | 'watched' | 'allowed';

export const OUTCOME_OPTIONS: { value: OutcomeFilter; label: string; tip: string }[] = [
  { value: 'all', label: 'All', tip: 'Every event' },
  { value: 'stopped', label: 'Stopped', tip: 'Blocked requests and challenges issued: the Overview "Web threats stopped" card' },
  { value: 'challenged', label: 'Challenged', tip: 'Challenges issued' },
  { value: 'blocked', label: 'Blocked', tip: 'Requests denied in Enforce (a deny in Watch only is not counted)' },
  { value: 'dropped', label: 'Dropped', tip: 'Connections dropped by the firewall' },
  { value: 'watched', label: 'Watched', tip: 'Watch-only detections: shadow denies, observed browser checks, and Watch-tagged requests' },
  { value: 'allowed', label: 'Allowed', tip: 'Requests let through' },
];

export function isOutcomeFilter(v: string | null | undefined): v is OutcomeFilter {
  return OUTCOME_OPTIONS.some((o) => o.value === v);
}

/** Signal tags beyond routine feed/verified-crawler classifications (mirrors pkg/engine.AlwaysRecordAllowed). */
export function isNotableSignalTag(tag: string): boolean {
  return tag !== '' && !tag.startsWith('feed:') && !tag.startsWith('crawler_verified:');
}

/** Whether ev records a watch-only observation (mirrors pkg/engine.IsWatchedEvent). */
export function isWatchedEvent(ev: Pick<AegisEvent, 'kind' | 'mode' | 'reason' | 'tags'>): boolean {
  if (ev.kind === 'request.denied' && ev.mode === 'shadow') return true;
  if ((ev.kind === 'challenge.solved' || ev.kind === 'challenge.failed') && (ev.reason ?? '').includes('-observed:')) {
    return true;
  }
  return ev.kind === 'request.allowed' && (ev.mode === 'shadow' || (ev.tags ?? []).some(isNotableSignalTag));
}

/** The same test the server applies for `?outcome=`, for the live buffer. */
export function matchesOutcome(ev: AegisEvent, outcome: OutcomeFilter): boolean {
  const shadowDeny = ev.kind === 'request.denied' && ev.mode === 'shadow';
  switch (outcome) {
    case 'all':
      return true;
    case 'stopped':
      return (ev.kind === 'request.denied' && !shadowDeny) || ev.kind === 'challenge.issued';
    case 'challenged':
      return ev.kind === 'challenge.issued';
    case 'blocked':
      return ev.kind === 'request.denied' && !shadowDeny;
    case 'dropped':
      return ev.kind === 'firewall.drop';
    case 'watched':
      return isWatchedEvent(ev);
    case 'allowed':
      return ev.kind === 'request.allowed';
  }
}

export interface OutcomeLabel {
  label: string;
  color: string;
  watch: boolean;
}

/** Allow / Challenge / Block / Drop, plus a Watch flag when observed without enforcing. */
export function outcomeLabel(ev: Pick<AegisEvent, 'kind' | 'mode' | 'reason' | 'tags'>): OutcomeLabel {
  const watch = isWatchedEvent(ev);
  switch (ev.kind) {
    case 'request.allowed':
      return { label: 'Allow', color: 'teal', watch };
    case 'request.denied':
      return { label: 'Block', color: 'red', watch };
    case 'challenge.issued':
      return { label: 'Challenge', color: 'yellow', watch: false };
    case 'firewall.drop':
      return { label: 'Drop', color: 'red', watch: false };
    case 'challenge.solved':
      return { label: 'Solved', color: 'teal', watch };
    case 'challenge.failed':
      return { label: 'Failed', color: 'red', watch };
    default:
      return { label: ev.kind, color: 'gray', watch: false };
  }
}
