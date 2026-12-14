import type { IntegrationsTab } from '../pages/IntegrationsPage';
import type { ProtectionTab } from '../pages/ProtectionPage';

export type TabKey =
  | 'overview'
  | 'events'
  | 'decisions'
  | 'explain'
  | 'agents'
  | 'sites'
  | 'domains'
  | 'profiles'
  | 'protection'
  | 'proxy'
  | 'integrations'
  | 'addons'
  | 'yaml';

/** Where the Console is: a page, and the sub-tab on pages that have one. */
export interface ConsoleRoute {
  tab: TabKey;
  protection: ProtectionTab;
  integrations: IntegrationsTab;
}

// The address bar uses the names the left menu uses, not the internal keys.
const SLUGS: Record<TabKey, string> = {
  overview: 'overview',
  events: 'events',
  decisions: 'bans',
  explain: 'test-request',
  agents: 'agents',
  sites: 'routes',
  domains: 'domains',
  profiles: 'rules',
  protection: 'protection',
  proxy: 'proxy',
  integrations: 'integrations',
  addons: 'add-ons',
  yaml: 'config',
};

const TAB_BY_SLUG = new Map<string, TabKey>(Object.entries(SLUGS).map(([k, v]) => [v, k as TabKey]));
const PROTECTION_TABS: ProtectionTab[] = ['scoring', 'ratelimits', 'feeds', 'traps', 'waf', 'bots'];
const INTEGRATIONS_TABS: IntegrationsTab[] = ['cloudflare', 'alerts', 'history'];

export const DEFAULT_ROUTE: ConsoleRoute = { tab: 'overview', protection: 'scoring', integrations: 'cloudflare' };

/** Reads "#protection/feeds" (or "#events"); anything unknown means Overview. */
export function parseHash(hash: string, fallback: ConsoleRoute = DEFAULT_ROUTE): ConsoleRoute {
  const [slug, sub] = hash.replace(/^#\/?/, '').split('/');
  const tab = TAB_BY_SLUG.get(slug ?? '');
  if (!tab) return { ...fallback, tab: 'overview' };
  const out = { ...fallback, tab };
  if (tab === 'protection' && PROTECTION_TABS.includes(sub as ProtectionTab)) out.protection = sub as ProtectionTab;
  if (tab === 'integrations' && INTEGRATIONS_TABS.includes(sub as IntegrationsTab)) out.integrations = sub as IntegrationsTab;
  return out;
}

/** The address for a place in the Console, e.g. "#protection/feeds". */
export function formatHash({ tab, protection, integrations }: ConsoleRoute): string {
  if (tab === 'protection') return `#protection/${protection}`;
  if (tab === 'integrations') return `#integrations/${integrations}`;
  return `#${SLUGS[tab]}`;
}
