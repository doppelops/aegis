import type { AegisEvent } from '../api/client';
import type { RouteConfig } from '../api/configTypes';

export interface RuleSubject {
  ip?: string;
  prefix?: string;
  asn?: number;
  userAgent?: string;
  path?: string;
  verifiedCaller?: string;
  headerFP?: string;
  country?: string;
  entityId?: string;
  entityKind?: string;
  entityLabel?: string;
}

export interface ThrottleTarget {
  /** Suggested rule name slug. */
  name: string;
  /** Matched verified crawler name, when verified. */
  verified?: string;
  /** Matched User-Agent substring, when unverified. */
  uaSubstring?: string;
  /** Readable label shown in the menu. */
  label: string;
}

/** Suggests a crawler-throttling target for an event row, or null when nothing identifies a crawler/UA. */
export function throttleTargetFor({ verifiedCaller, userAgent }: Pick<RuleSubject, 'verifiedCaller' | 'userAgent'>): ThrottleTarget | null {
  if (verifiedCaller && verifiedCaller.trim()) {
    const v = verifiedCaller.trim();
    const slug = v.toLowerCase().replace(/[^a-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 48) || 'crawler';
    return { name: slug, verified: v, label: v };
  }
  const ua = userAgent?.replace(/[\r\n]+/g, ' ').trim();
  if (!ua) return null;
  // Extract a clean bot token when present (e.g. "GPTBot", "ClaudeBot", "meta-externalagent"), otherwise a trimmed prefix.
  const tokenMatch = /([A-Za-z0-9._-]*(?:bot|crawl|spider|agent|fetch|slurp|scraper|http|python|curl)[A-Za-z0-9._-]*)/i.exec(ua);
  const sub = (tokenMatch ? tokenMatch[1] : ua.slice(0, 64)).trim();
  if (!sub) return null;
  const slug = sub.toLowerCase().replace(/[^a-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 48) || 'crawler';
  return { name: slug, uaSubstring: sub, label: sub };
}

/**
 * The policy profile a rule for this traffic belongs in: the one the route uses, never assumed to be
 * "default". With no route, a caller on Traffic & agents (preferAgent) gets an MCP/A2A/agent route's
 * profile; anything else gets the profile most website routes use.
 */
export function profileForRoute(routes: RouteConfig[] | undefined, routeName?: string, preferAgent = false): string {
  const list = routes ?? [];
  const named = routeName ? list.find((r) => r.name === routeName) : undefined;
  if (named) return named.profile || 'default';
  const isAgent = (r: RouteConfig) => r.protocol === 'mcp' || r.protocol === 'a2a' || r.protocol === 'agent';
  if (preferAgent) {
    const agent = list.find(isAgent);
    if (agent) return agent.profile || 'default';
  }
  const web = list.filter((r) => !isAgent(r));
  const counts = new Map<string, number>();
  for (const r of web.length ? web : list) counts.set(r.profile || 'default', (counts.get(r.profile || 'default') ?? 0) + 1);
  let best = 'default';
  let most = 0;
  for (const [profile, n] of counts) {
    if (n > most) [best, most] = [profile, n];
  }
  return best;
}

/** What a request event can be acted on by (the menus' subject). */
export function eventSubject(e: AegisEvent): RuleSubject {
  return {
    ip: e.client_ip,
    prefix: e.prefix,
    asn: e.asn,
    userAgent: e.user_agent,
    path: e.path,
    verifiedCaller: e.verified_caller,
    headerFP: e.header_fp,
    country: e.country,
    entityId: e.entity_id,
    entityKind: e.entity_kind,
    entityLabel: e.entity_label,
  };
}
