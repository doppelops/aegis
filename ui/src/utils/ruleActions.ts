import type { RouteConfig } from '../api/configTypes';
import { Outcome, RuleDraft } from './ruleBuilder';

/** One 1-click rule the Console offers next to traffic. */
export interface RuleAction {
  key: string;
  label: string;
  tone?: 'allow' | 'challenge' | 'block';
  draft: RuleDraft;
}

export interface RuleActionGroup {
  group: string;
  items: RuleAction[];
}

export interface RuleSubject {
  ip?: string;
  prefix?: string;
  asn?: number;
  userAgent?: string;
  path?: string;
  verifiedCaller?: string;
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

const draft = (type: 'ip' | 'asn' | 'ua' | 'path', value: string, outcome: Outcome): RuleDraft => ({
  conditions: [{ type, value }],
  keepCrawlers: type !== 'ip' && (outcome === 'challenge' || outcome === 'block'),
  outcome,
  mode: '',
});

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

/** Grouped 1-click rules for everything known about a request (Allow, Challenge, Block per dimension). */
export function ruleActionGroupsFor({ ip, asn, userAgent, path }: RuleSubject): RuleActionGroup[] {
  const groups: RuleActionGroup[] = [];
  const cleanIP = ip?.trim();
  if (cleanIP) {
    groups.push({
      group: `IP (${cleanIP})`,
      items: [
        { key: 'ip-allow', label: `Allow this IP`, tone: 'allow', draft: draft('ip', cleanIP, 'allow') },
        { key: 'ip-challenge', label: `Challenge this IP`, tone: 'challenge', draft: draft('ip', cleanIP, 'challenge') },
        { key: 'ip-block', label: `Block this IP`, tone: 'block', draft: draft('ip', cleanIP, 'block') },
      ],
    });
  }
  if (asn && asn > 0) {
    groups.push({
      group: `Network (AS${asn})`,
      items: [
        { key: 'asn-allow', label: `Allow this network (AS${asn})`, tone: 'allow', draft: draft('asn', `AS${asn}`, 'allow') },
        { key: 'asn-challenge', label: `Challenge this network (AS${asn})`, tone: 'challenge', draft: draft('asn', `AS${asn}`, 'challenge') },
        { key: 'asn-block', label: `Block this network (AS${asn})`, tone: 'block', draft: draft('asn', `AS${asn}`, 'block') },
      ],
    });
  }
  const ua = userAgent?.replace(/[\r\n]+/g, ' ').trim().slice(0, 200);
  if (ua) {
    groups.push({
      group: 'User-Agent',
      items: [
        { key: 'ua-allow', label: 'Allow this User-Agent', tone: 'allow', draft: draft('ua', ua, 'allow') },
        { key: 'ua-challenge', label: 'Challenge this User-Agent', tone: 'challenge', draft: draft('ua', ua, 'challenge') },
        { key: 'ua-block', label: 'Block this User-Agent', tone: 'block', draft: draft('ua', ua, 'block') },
      ],
    });
  }
  if (path && path.startsWith('/')) {
    groups.push({
      group: 'Path',
      items: [
        { key: 'path-allow', label: 'Allow this path', tone: 'allow', draft: draft('path', path, 'allow') },
        { key: 'path-challenge', label: 'Challenge this path', tone: 'challenge', draft: draft('path', path, 'challenge') },
        { key: 'path-block', label: 'Block this path', tone: 'block', draft: draft('path', path, 'block') },
      ],
    });
  }
  return groups;
}

/** Flat list of all 1-click rules for this traffic. */
export function ruleActionsFor(subject: RuleSubject): RuleAction[] {
  return ruleActionGroupsFor(subject).flatMap((g) => g.items);
}

/**
 * The policy profile a rule for this traffic belongs in: the one the route uses, never assumed to be
 * "default". With no route (a caller on Traffic & agents), an MCP/A2A/agent route's profile; else the
 * only route's profile.
 */
export function profileForRoute(routes: RouteConfig[] | undefined, routeName?: string, preferAgent = false): string {
  const list = routes ?? [];
  const named = routeName ? list.find((r) => r.name === routeName) : undefined;
  if (named) return named.profile || 'default';
  if (preferAgent) {
    const agent = list.find((r) => r.protocol === 'mcp' || r.protocol === 'a2a' || r.protocol === 'agent');
    if (agent) return agent.profile || 'default';
  }
  return list.length === 1 ? list[0].profile || 'default' : 'default';
}
