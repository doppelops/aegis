import type { RouteConfig } from '../api/configTypes';
import { Outcome, RuleDraft } from './ruleBuilder';

/** One 1-click rule the Console offers next to traffic. */
export interface RuleAction {
  key: string;
  label: string;
  draft: RuleDraft;
}

export interface RuleSubject {
  asn?: number;
  userAgent?: string;
  path?: string;
}

const draft = (type: 'asn' | 'ua' | 'path', value: string, outcome: Outcome): RuleDraft => ({
  conditions: [{ type, value }],
  keepCrawlers: outcome === 'challenge' || outcome === 'block',
  outcome,
  mode: '',
});

/** The rules that make sense for what is known about a request. */
export function ruleActionsFor({ asn, userAgent, path }: RuleSubject): RuleAction[] {
  const out: RuleAction[] = [];
  if (asn && asn > 0) {
    out.push({ key: 'asn-challenge', label: `Challenge this network (AS${asn})`, draft: draft('asn', `AS${asn}`, 'challenge') });
    out.push({ key: 'asn-block', label: `Block this network (AS${asn})`, draft: draft('asn', `AS${asn}`, 'block') });
  }
  const ua = userAgent?.replace(/[\r\n]+/g, ' ').trim().slice(0, 200);
  if (ua) {
    out.push({ key: 'ua-challenge', label: 'Challenge this User-Agent', draft: draft('ua', ua, 'challenge') });
    out.push({ key: 'ua-block', label: 'Block this User-Agent', draft: draft('ua', ua, 'block') });
  }
  if (path && path.startsWith('/')) {
    out.push({ key: 'path-block', label: 'Block this path', draft: draft('path', path, 'block') });
    out.push({ key: 'path-allow', label: 'Allow this path', draft: draft('path', path, 'allow') });
  }
  return out;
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
