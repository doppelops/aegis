import { AegisEvent, NodeStatus, RouteActivity } from '../api/client';
import { RouteConfig } from '../api/configTypes';
import { plainHostname } from './input';

export interface CatchAllHostHit {
  host: string;
  events: number;
  lastSeenAt: string;
}

export interface CatchAllHitSummary {
  route: RouteActivity;
  hosts: CatchAllHostHit[];
}

/** Reports whether a route's host matcher acts as a catch-all (empty or "*"). */
export function isCatchAllHosts(hosts?: string[]): boolean {
  if (!hosts || hosts.length === 0) return true;
  return hosts.some((h) => h.trim() === '*');
}

function collectCoveredHosts(status: NodeStatus | null, configuredRoutes?: RouteConfig[]): Set<string> {
  const covered = new Set<string>();
  const source: { hosts?: string[] }[] = configuredRoutes ?? status?.route_activity ?? [];
  for (const r of source) {
    if (isCatchAllHosts(r.hosts) || !r.hosts?.length) continue;
    for (const h of r.hosts) {
      const norm = h.trim().toLowerCase();
      if (norm) covered.add(norm);
    }
  }
  return covered;
}

/** Returns catch-all routes that have received live traffic, omitting hosts already covered by a specific site. */
export function catchAllTrafficHits(
  status: NodeStatus | null,
  events: AegisEvent[],
  configuredRoutes?: RouteConfig[],
): CatchAllHitSummary[] {
  const activity = status?.route_activity ?? [];
  const activeCatchAlls = activity.filter((a) => isCatchAllHosts(a.hosts) && a.requests > 0);
  if (activeCatchAlls.length === 0) return [];

  const coveredHosts = collectCoveredHosts(status, configuredRoutes);

  return activeCatchAlls
    .map((route) => {
      const byHost = new Map<string, CatchAllHostHit>();
      let rawMatchedCount = 0;
      for (const ev of events) {
        if (ev.route !== route.name || !ev.host) continue;
        rawMatchedCount += 1;
        const host = plainHostname(ev.host);
        if (!host || coveredHosts.has(host)) continue;
        const prev = byHost.get(host);
        if (!prev) {
          byHost.set(host, { host, events: 1, lastSeenAt: ev.timestamp });
        } else {
          prev.events += 1;
          if (new Date(ev.timestamp).getTime() > new Date(prev.lastSeenAt).getTime()) {
            prev.lastSeenAt = ev.timestamp;
          }
        }
      }
      const hosts = Array.from(byHost.values()).sort((a, b) => b.events - a.events || a.host.localeCompare(b.host));
      return { route, hosts, hide: hosts.length === 0 && rawMatchedCount > 0 };
    })
    .filter((entry) => !entry.hide)
    .map(({ route, hosts }) => ({ route, hosts }));
}
