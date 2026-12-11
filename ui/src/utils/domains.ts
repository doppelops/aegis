import { DomainStatus, DomainsReport } from '../api/client';

/** Reports whether a hostname's status asks the operator to do something. */
export function isAttention(status: DomainStatus): boolean {
  return status === 'unmatched' || status === 'catch_all' || status === 'not_set_up';
}

/** Counts the hostnames that need attention, leaving out direct IPs and made-up hosts. */
export function attentionCount(report: DomainsReport | null): number {
  let count = 0;
  for (const d of report?.domains ?? []) {
    if (d.domain === '') continue;
    if (d.hostnames.length === 0) {
      if (isAttention(d.status)) count++;
      continue;
    }
    count += d.hostnames.filter((h) => isAttention(h.status)).length;
  }
  return count;
}

/** Counts the domains, as listed on the Domains page, leaving out direct IPs and made-up hosts. */
export function domainCount(report: DomainsReport | null): number {
  return (report?.domains ?? []).filter((d) => d.domain !== '').length;
}

/** Lists the domains that have a site set up, sorted: what this Aegis protects. */
export function protectedDomains(report: DomainsReport | null): string[] {
  const names = (report?.domains ?? [])
    .filter((d) => d.domain !== '' && d.hostnames.some((h) => Boolean(h.site)))
    .map((d) => d.domain);
  return Array.from(new Set(names)).sort((a, b) => a.localeCompare(b));
}
