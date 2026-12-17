// Plain-English names for stored decisions, shared by the Bans & blocks page and the Events menu.

export type DecisionAction = 'deny' | 'pow' | 'allow';

export const SCOPE_LABELS: Record<string, string> = {
  ip: 'IP address',
  prefix: 'Subnet',
  asn: 'Network (ASN)',
  ja4: 'TLS fingerprint (JA4)',
  header_fp: 'Header fingerprint',
  ua: 'User-Agent contains',
  country: 'Country',
};

export const SCOPE_PLACEHOLDERS: Record<string, string> = {
  ip: '203.0.113.10',
  prefix: '203.0.113.0/24',
  asn: '64512',
  ja4: 't13d1516h2_...',
  header_fp: 'ge11nn12enus_6fdfd694395a',
  ua: 'Applebot',
  country: 'CN',
};

export const ACTION_LABELS: Record<DecisionAction, string> = { deny: 'Block', pow: 'Challenge', allow: 'Allow' };

export const ACTION_TONES: Record<DecisionAction, 'block' | 'challenge' | 'allow'> = { deny: 'block', pow: 'challenge', allow: 'allow' };

// Anyone can send a User-Agent or seem to come from a country, and a JA4 is shared by every copy of a
// browser, so the server refuses to allow on them (engine.AllowableScope).
export function canAllow(scope: string): boolean {
  return scope === 'ip' || scope === 'prefix' || scope === 'asn' || scope === 'header_fp';
}

export const DURATIONS = [
  { value: '1h', label: '1 hour' },
  { value: '24h', label: '24 hours' },
  { value: '168h', label: '7 days' },
  { value: '', label: 'Permanent' },
];

export function scopeLabel(scope: string): string {
  return SCOPE_LABELS[scope] ?? scope;
}

export function actionLabel(action: string): string {
  return ACTION_LABELS[action as DecisionAction] ?? action;
}

// expiresIn says how long a decision has left: "in 42m", "in 3h 5m", "in 6d 2h", "expired", "never".
export function expiresIn(expiresAt: string | undefined, now: number): string {
  if (!expiresAt) return 'never';
  const ms = new Date(expiresAt).getTime() - now;
  if (!Number.isFinite(ms)) return '-';
  if (ms <= 0) return 'expired';
  const mins = Math.max(Math.round(ms / 60_000), 1);
  if (mins < 60) return `in ${mins}m`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `in ${hours}h ${mins % 60}m`;
  return `in ${Math.floor(hours / 24)}d ${hours % 24}h`;
}

/** What a right-click menu row acts on. */
export interface DecisionTarget {
  id: 'entity' | 'ip' | 'prefix' | 'asn' | 'ua' | 'header_fp' | 'country' | 'path';
  /** Row title, e.g. "IP 203.0.113.9" or "Applebot (not verified)". */
  title: string;
  /** Words for button names: "Block <noun>" (e.g. "this IP"). */
  noun: string;
  /** Decision scope for a temporary action; none for a path, which only a rule can match. */
  scope?: string;
  value: string;
  /** The operator may edit the value before acting (User-Agent text, path prefix). */
  editable?: boolean;
  /** Rule condition a Permanent action opens the builder with; none: a permanent decision instead. */
  ruleType?: 'ip' | 'asn' | 'ua' | 'path' | 'country';
}

export interface TargetSubject {
  ip?: string;
  prefix?: string;
  asn?: number;
  userAgent?: string;
  path?: string;
  headerFP?: string;
  country?: string;
  entityId?: string;
  entityKind?: string;
  entityLabel?: string;
}

/**
 * The bot token of a User-Agent (GPTBot, Applebot, curl). With none, the whole User-Agent: a cut-down
 * browser string such as "Mozilla/5.0 (Windows NT 10.0" would match most real visitors.
 */
export function uaToken(ua: string): string {
  const clean = ua.replace(/[\r\n]+/g, ' ').trim();
  const m = /([A-Za-z0-9._-]*(?:bot|crawl|spider|agent|fetch|slurp|scraper|http|python|curl)[A-Za-z0-9._-]*)/i.exec(clean);
  return m ? m[1].slice(0, 64) : clean.slice(0, 200);
}

/** The named entity behind a row (a crawler, an agent, a cluster) as a target; a visitor is its IP or subnet. */
function entityTarget(s: TargetSubject): DecisionTarget | null {
  const [kind, ...rest] = (s.entityId ?? '').split(':');
  const name = rest.join(':').replace(/:unverified$/, '');
  if (!name) return null;
  const title = s.entityLabel || name;
  if (kind === 'crawler' || kind === 'agent') {
    return { id: 'entity', title, noun: `this ${kind}`, scope: 'ua', value: name, ruleType: 'ua' };
  }
  if (kind === 'cluster') return { id: 'entity', title: `Cluster ${title}`, noun: 'this cluster', scope: 'header_fp', value: name };
  return null;
}

/** Everything a row's request can be acted on by, its named entity first. */
export function decisionTargetsFor(s: TargetSubject): DecisionTarget[] {
  const out: DecisionTarget[] = [];
  const ent = entityTarget(s);
  if (ent) out.push(ent);
  const visitor = s.entityKind === 'visitor';
  if (s.ip) out.push({ id: 'ip', title: `${visitor ? 'This visitor · ' : ''}IP ${s.ip}`, noun: 'this IP', scope: 'ip', value: s.ip, ruleType: 'ip' });
  if (s.prefix) out.push({ id: 'prefix', title: `Subnet ${s.prefix}`, noun: 'this subnet', scope: 'prefix', value: s.prefix, ruleType: 'ip' });
  if (s.asn && s.asn > 0) out.push({ id: 'asn', title: `Network AS${s.asn}`, noun: 'this network', scope: 'asn', value: String(s.asn), ruleType: 'asn' });
  const token = s.userAgent ? uaToken(s.userAgent) : '';
  const same = (scope: string, v: string) => ent?.scope === scope && ent.value.toLowerCase() === v.toLowerCase();
  if (token.length >= 3 && !same('ua', token)) out.push({ id: 'ua', title: 'User-Agent contains', noun: 'this User-Agent', scope: 'ua', value: token, editable: true, ruleType: 'ua' });
  if (s.headerFP && !same('header_fp', s.headerFP)) out.push({ id: 'header_fp', title: `Header FP ${s.headerFP}`, noun: 'this header fingerprint', scope: 'header_fp', value: s.headerFP });
  if (s.country) out.push({ id: 'country', title: `Country ${s.country}`, noun: 'this country', scope: 'country', value: s.country, ruleType: 'country' });
  if (s.path?.startsWith('/')) out.push({ id: 'path', title: 'Path', noun: 'this path', value: s.path, editable: true, ruleType: 'path' });
  return out;
}
