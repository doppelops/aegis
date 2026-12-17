import { AegisEvent, ProtectionSummary, SummaryASN, SummaryCountry, SummaryHost, SummaryMethod, SummaryPath, SummaryTimelineBucket } from '../api/client';

const METHOD_DEFS: { id: string; label: string; kind: string }[] = [
  { id: 'pow_wall', label: 'PoW Challenge Wall', kind: 'challenge' },
  { id: 'automation', label: 'Headless Browser Check', kind: 'scraper' },
  { id: 'interaction', label: 'Faked-input Check', kind: 'scraper' },
  { id: 'ladder', label: 'Press and Hold / Code', kind: 'challenge' },
  { id: 'waf', label: 'Web Firewall (WAF)', kind: 'waf' },
  { id: 'traps', label: 'Traps & Honeypots', kind: 'trap' },
  { id: 'threat_feeds', label: 'Threat Blocklists', kind: 'feed' },
  { id: 'datacenter', label: 'Datacenter / Cloud Risk', kind: 'datacenter' },
  { id: 'impersonation', label: 'Fake Crawler Check', kind: 'scraper' },
  { id: 'rate_limit', label: 'Rate Limits & Replay', kind: 'behavior' },
  { id: 'policy_scoring', label: 'Scoring & Policy Rules', kind: 'policy' },
];

/** Builds a best-effort ProtectionSummary from in-memory events when /api/v1/events/summary is unavailable. */
export function buildFallbackSummary(events: AegisEvent[], sinceIso: string, untilIso: string): ProtectionSummary {
  const sinceMs = Date.parse(sinceIso) || Date.now() - 24 * 3600_000;
  const untilMs = Date.parse(untilIso) || Date.now();
  const spanMs = Math.max(untilMs - sinceMs, 60_000);
  const bucketCount = 36;
  const stepMs = Math.max(Math.ceil(spanMs / bucketCount), 60_000);
  const alignedStart = Math.floor(sinceMs / stepMs) * stepMs;

  const timeline: SummaryTimelineBucket[] = Array.from({ length: bucketCount }, (_, i) => ({
    bucket: new Date(alignedStart + i * stepMs).toISOString(),
    allowed: 0,
    challenged: 0,
    blocked: 0,
    router_drops: 0,
  }));

  const web = {
    total: 0,
    allowed: 0,
    challenged: 0,
    challenge_solved: 0,
    challenge_failed: 0,
    denied: 0,
    replayed: 0,
    challenge_stop_rate: 0,
    datacenter_requests: 0,
    datacenter_blocked: 0,
  };

  const routerIPs = new Set<string>();
  let routerDrops = 0;
  let automationBlocked = 0;
  let ladderBlocked = 0;

  const methodsMap = new Map<string, SummaryMethod>();
  for (const def of METHOD_DEFS) {
    methodsMap.set(def.id, { ...def, blocked: 0, observed: 0 });
  }
  const incMethod = (id: string, field: 'blocked' | 'observed', n = 1) => {
    const m = methodsMap.get(id);
    if (m) m[field] += n;
  };

  const asnMap = new Map<number, SummaryASN>();
  const ccMap = new Map<string, SummaryCountry>();
  const hostMap = new Map<string, SummaryHost>();
  const pathBuckets = new Map<string, { allowed: number; challenged: number; blocked: number; humanRisk: number; reasons: Map<string, number> }>();
  const pathChildren = new Map<string, string[]>();
  const pathCollapsed = new Set<string>();

  const looksDynamic = (seg: string) => !seg || seg.length > 24 || /[0-9%=@]/.test(seg);
  const resolvePathKey = (raw?: string): string => {
    const clean = (raw ?? '').split('?')[0].trim();
    if (!clean) return '';
    const trimmed = clean.replace(/^\/+|\/+$/g, '');
    if (!trimmed) return '/';
    const parts = trimmed.split('/');
    if (parts.length === 1) return `/${parts[0]}`;
    const parent = `/${parts[0]}`;
    const wild = `${parent}/*`;
    const isWild = parts.length >= 3 || looksDynamic(parts[1]);
    if (pathCollapsed.has(parent)) return wild;
    const collapseParent = () => {
      const dst = pathBuckets.get(wild) ?? { allowed: 0, challenged: 0, blocked: 0, humanRisk: 0, reasons: new Map<string, number>() };
      for (const child of pathChildren.get(parent) ?? []) {
        const cur = pathBuckets.get(child);
        if (!cur) continue;
        dst.allowed += cur.allowed;
        dst.challenged += cur.challenged;
        dst.blocked += cur.blocked;
        dst.humanRisk += cur.humanRisk;
        for (const [r, n] of cur.reasons) dst.reasons.set(r, (dst.reasons.get(r) ?? 0) + n);
        pathBuckets.delete(child);
      }
      pathBuckets.set(wild, dst);
      pathChildren.delete(parent);
      pathCollapsed.add(parent);
      return wild;
    };
    if (isWild) return collapseParent();
    const key = `${parent}/${parts[1]}`;
    if (pathBuckets.has(key)) return key;
    const kids = pathChildren.get(parent) ?? [];
    if (kids.length >= 3) return collapseParent();
    kids.push(key);
    pathChildren.set(parent, kids);
    return key;
  };
  const stopReasonOf = (ev: AegisEvent): string => {
    if (!ev.reason || ev.reason === 'score-pow' || ev.reason === 'score-metarefresh' || ev.reason === 'score-deny') {
      const tag = (ev.tags ?? []).find((t) => !t.startsWith('feed:safelist') && !t.startsWith('crawler_verified:'));
      if (tag) return tag;
    }
    return ev.reason ?? '';
  };
  // Keep in sync with internal/ingress/admin/summary_paths.go (matchesHardBotToken / isHumanRiskHit).
  const isHardBotToken = (s?: string): boolean => {
    if (!s) return false;
    return (
      ['waf:', 'trap:', 'honeypot:', 'robots:', 'crawler_impersonation:', 'feed:blocklist', 'feed:challengelist', 'decision:', 'console:', 'replay'].some((p) =>
        s.startsWith(p),
      ) ||
      s.includes('impersonation') ||
      s.endsWith(':proven')
    );
  };
  const isHumanRisk = (ev: AegisEvent): boolean => {
    if (ev.datacenter || ev.entity_kind === 'cluster') return false;
    if (ev.traffic && ev.traffic !== 'browser') return false;
    if (isHardBotToken(ev.reason) || (ev.tags ?? []).some((t) => isHardBotToken(t))) return false;
    if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(ev.method ?? '') || Boolean(ev.pass_tier)) return true;
    if ((ev.header_fp ?? '').length >= 5 && ev.header_fp![4].toLowerCase() === 'c') return true;
    const nav = ev.sec_fetch_mode === 'navigate' || ev.sec_fetch_site === 'same-origin' || ev.sec_fetch_site === 'cross-site';
    if (!nav) return false;
    const soft =
      ev.action === 'metarefresh' ||
      (ev.reason ?? '').startsWith('behavior:') ||
      (ev.tags ?? []).some((t) => t.startsWith('behavior:')) ||
      (ev.kind === 'challenge.issued' && ev.score > 0 && ev.score < 60);
    return soft;
  };

  for (const ev of events) {
    const ts = Date.parse(ev.timestamp);
    if (Number.isFinite(ts) && (ts < sinceMs || ts > untilMs)) continue;
    const bIdx = Number.isFinite(ts) ? Math.min(Math.max(Math.floor((ts - alignedStart) / stepMs), 0), bucketCount - 1) : bucketCount - 1;
    const bucket = timeline[bIdx];

    if (ev.kind === 'firewall.drop') {
      routerDrops++;
      if (ev.client_ip) routerIPs.add(ev.client_ip);
      bucket.router_drops++;
      continue;
    }

    const isShadow = ev.mode === 'shadow';
    const reason = (ev.reason ?? '').toLowerCase();
    // Sent on to the press-and-hold or code step: the same visitor's challenge going on, not a new
    // visit (mirrors ladderStep in internal/ingress/admin/summary.go).
    if (ev.kind === 'challenge.issued' && (reason.includes('-stepup') || reason === 'hold:not_held' || reason === 'code:wrong')) {
      if (reason.includes('-stepup')) {
        incMethod('ladder', 'observed');
        incMethod(reason.split('-stepup')[0], 'observed');
      }
      continue;
    }
    const isBlocked = (ev.kind === 'request.denied' && !isShadow) || ev.kind === 'challenge.failed' || ev.kind === 'token.replayed';
    const isChallenged = ev.kind === 'challenge.issued';

    if (ev.datacenter && (ev.kind === 'request.allowed' || (ev.kind === 'request.denied' && !isShadow) || ev.kind === 'challenge.issued')) {
      web.datacenter_requests++;
      if ((ev.kind === 'request.denied' && !isShadow) || isChallenged) web.datacenter_blocked++;
    }

    if (ev.kind === 'request.allowed') {
      web.allowed++;
      bucket.allowed++;
    } else if (ev.kind === 'challenge.solved') {
      web.challenge_solved++;
      if (reason.includes('automation-observed:')) incMethod('automation', 'observed');
      // A pass can carry both sightings ("automation-observed:…; interaction-observed:…").
      if (reason.includes('interaction-observed:')) incMethod('interaction', 'observed');
    } else if (ev.kind === 'challenge.issued') {
      web.challenged++;
      bucket.challenged++;
    } else if (ev.kind === 'challenge.failed') {
      web.challenge_failed++;
      if (reason.startsWith('automation:')) {
        incMethod('automation', 'blocked');
        automationBlocked++;
      } else if (reason === 'hold:not_held' || reason === 'code:wrong' || reason.endsWith(':proven')) {
        incMethod('ladder', 'blocked');
        ladderBlocked++;
      }
    } else if (ev.kind === 'token.replayed') {
      web.replayed++;
      incMethod('rate_limit', 'blocked');
    } else if (ev.kind === 'request.denied') {
      if (!isShadow) {
        web.denied++;
        bucket.blocked++;
      }
      if (reason.startsWith('waf:')) incMethod('waf', isShadow ? 'observed' : 'blocked');
      else if (reason.startsWith('automation-observed:')) incMethod('automation', 'observed');
      else if (reason.startsWith('automation:')) incMethod('automation', 'blocked');
      else if (reason.startsWith('trap:') || reason.startsWith('honeypot:')) incMethod('traps', isShadow ? 'observed' : 'blocked');
      else if (reason.includes('impersonation')) incMethod('impersonation', isShadow ? 'observed' : 'blocked');
      else if (reason.includes('feed:blocklist') || reason.includes('feed:challengelist')) incMethod('threat_feeds', isShadow ? 'observed' : 'blocked');
      else if (reason.startsWith('behavior:') || reason.includes('replay')) incMethod('rate_limit', isShadow ? 'observed' : 'blocked');
      else if (ev.datacenter || reason.includes('feed:datacenter') || reason.includes('datacenter-challenge') || reason.includes('datacenter-deny')) incMethod('datacenter', isShadow ? 'observed' : 'blocked');
      else if (!isShadow) incMethod('policy_scoring', 'blocked');
    }

    if (ev.asn && ev.asn > 0) {
      const rec = asnMap.get(ev.asn) ?? { asn: ev.asn, asn_org: ev.asn_org, datacenter: ev.datacenter, total: 0, blocked: 0, challenged: 0 };
      if (!rec.asn_org && ev.asn_org) rec.asn_org = ev.asn_org;
      if (ev.datacenter) rec.datacenter = true;
      rec.total++;
      if (isBlocked) rec.blocked++;
      if (isChallenged) rec.challenged++;
      asnMap.set(ev.asn, rec);
    }
    if (ev.country) {
      const rec = ccMap.get(ev.country) ?? { country: ev.country, total: 0, blocked: 0, challenged: 0 };
      rec.total++;
      if (isBlocked) rec.blocked++;
      if (isChallenged) rec.challenged++;
      ccMap.set(ev.country, rec);
    }
    if (ev.host) {
      const h = ev.host.toLowerCase();
      const rec = hostMap.get(h) ?? { host: h, allowed: 0, challenged: 0, blocked: 0 };
      if (ev.kind === 'request.allowed' || ev.kind === 'challenge.solved') rec.allowed++;
      else if (isChallenged) rec.challenged++;
      else if (isBlocked) rec.blocked++;
      hostMap.set(h, rec);
    }
    if (ev.path && (ev.kind === 'request.allowed' || isChallenged || (ev.kind === 'request.denied' && !isShadow))) {
      const key = resolvePathKey(ev.path);
      if (key) {
        const rec = pathBuckets.get(key) ?? { allowed: 0, challenged: 0, blocked: 0, humanRisk: 0, reasons: new Map<string, number>() };
        if (ev.kind === 'request.allowed') {
          rec.allowed++;
        } else {
          if (isChallenged) rec.challenged++;
          else rec.blocked++;
          const r = stopReasonOf(ev);
          if (r) rec.reasons.set(r, (rec.reasons.get(r) ?? 0) + 1);
          if (isHumanRisk(ev)) rec.humanRisk++;
        }
        pathBuckets.set(key, rec);
      }
    }
  }

  web.total = web.allowed + web.challenged + web.denied;
  const unpassed = Math.max(0, web.challenged - web.challenge_solved);
  incMethod('pow_wall', 'blocked', Math.max(0, unpassed - automationBlocked - ladderBlocked));
  web.challenge_stop_rate = web.challenged > 0 ? Math.max(0, Math.min(1, unpassed / web.challenged)) : 0;

  const sortThreat = <T extends { blocked: number; challenged: number; total: number }>(list: T[]) =>
    list.sort((a, b) => b.blocked + b.challenged - (a.blocked + a.challenged) || b.total - a.total).slice(0, 10);

  return {
    since: new Date(sinceMs).toISOString(),
    until: new Date(untilMs).toISOString(),
    truncated: false,
    web,
    router: { firewall_drops: routerDrops, unique_ips: routerIPs.size },
    methods: Array.from(methodsMap.values()),
    top_asns: sortThreat(Array.from(asnMap.values())),
    top_countries: sortThreat(Array.from(ccMap.values())),
    top_hosts: Array.from(hostMap.values())
      .sort((a, b) => b.blocked + b.challenged - (a.blocked + a.challenged) || b.allowed - a.allowed)
      .slice(0, 10),
    top_paths: Array.from(pathBuckets.entries())
      .filter(([, p]) => p.blocked + p.challenged > 0)
      .map(([path, p]): SummaryPath => {
        let topReason = '';
        let bestN = 0;
        for (const [r, n] of p.reasons) {
          if (n > bestN || (n === bestN && (!topReason || r < topReason))) {
            topReason = r;
            bestN = n;
          }
        }
        return {
          path,
          allowed: p.allowed,
          challenged: p.challenged,
          blocked: p.blocked,
          ...(topReason ? { top_reason: topReason } : {}),
          ...(p.humanRisk > 0 ? { human_risk_hits: p.humanRisk } : {}),
        };
      })
      .sort((a, b) => {
        const aRisk = (a.human_risk_hits ?? 0) > 0 ? 1 : 0;
        const bRisk = (b.human_risk_hits ?? 0) > 0 ? 1 : 0;
        if (aRisk !== bRisk) return bRisk - aRisk;
        return (
          (b.human_risk_hits ?? 0) - (a.human_risk_hits ?? 0) ||
          b.blocked + b.challenged - (a.blocked + a.challenged) ||
          b.allowed - a.allowed ||
          a.path.localeCompare(b.path)
        );
      })
      .slice(0, 10),
    timeline,
  };
}
