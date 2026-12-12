import type { AegisEvent } from '../api/client';

// What happened to a request, in the Console's plain words. These follow the same rules as the
// `outcome` filter of GET /api/v1/events and the Overview cards, so a number on Overview and the list
// behind it agree.

export type OutcomeFilter = 'all' | 'stopped' | 'challenged' | 'blocked' | 'dropped' | 'allowed';

export const OUTCOME_OPTIONS: { value: OutcomeFilter; label: string; tip: string }[] = [
  { value: 'all', label: 'All', tip: 'Every event' },
  { value: 'stopped', label: 'Stopped', tip: 'Blocked requests and challenges issued: the Overview "Web threats stopped" card' },
  { value: 'challenged', label: 'Challenged', tip: 'Challenges issued' },
  { value: 'blocked', label: 'Blocked', tip: 'Requests denied in Enforce (a deny in Watch only is not counted)' },
  { value: 'dropped', label: 'Dropped', tip: 'Connections dropped by the firewall' },
  { value: 'allowed', label: 'Allowed', tip: 'Requests let through' },
];

export function isOutcomeFilter(v: string | null | undefined): v is OutcomeFilter {
  return OUTCOME_OPTIONS.some((o) => o.value === v);
}

/** The same test the server applies for `?outcome=`, for the live buffer. */
export function matchesOutcome(ev: AegisEvent, outcome: OutcomeFilter): boolean {
  const watched = ev.kind === 'request.denied' && ev.mode === 'shadow';
  switch (outcome) {
    case 'all':
      return true;
    case 'stopped':
      return (ev.kind === 'request.denied' && !watched) || ev.kind === 'challenge.issued';
    case 'challenged':
      return ev.kind === 'challenge.issued';
    case 'blocked':
      return ev.kind === 'request.denied' && !watched;
    case 'dropped':
      return ev.kind === 'firewall.drop';
    case 'allowed':
      return ev.kind === 'request.allowed';
  }
}

export interface OutcomeLabel {
  label: string;
  color: string;
  watch: boolean;
}

/** Allow / Challenge / Block / Drop, plus a Watch flag when Enforce was off for that decision. */
export function outcomeLabel(ev: Pick<AegisEvent, 'kind' | 'mode'>): OutcomeLabel {
  const watch = ev.mode === 'shadow' && ev.kind === 'request.denied';
  switch (ev.kind) {
    case 'request.allowed':
      return { label: 'Allow', color: 'teal', watch: false };
    case 'request.denied':
      return { label: 'Block', color: 'red', watch };
    case 'challenge.issued':
      return { label: 'Challenge', color: 'orange', watch: false };
    case 'firewall.drop':
      return { label: 'Drop', color: 'grape', watch: false };
    case 'challenge.solved':
      return { label: 'Solved', color: 'teal', watch: false };
    case 'challenge.failed':
      return { label: 'Failed', color: 'red', watch: false };
    default:
      return { label: ev.kind, color: 'gray', watch: false };
  }
}
