const LABEL = '[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?';
const NAME = new RegExp(`^${LABEL}(\\.${LABEL})*$`);
const IPV6 = /^\[[0-9a-f:.]+\]$/;

/**
 * Returns host in lower case without port or trailing dot, or '' if it is not a plain hostname.
 * Visitors choose the Host they send, so a name seen in traffic can be anything: only a plain
 * hostname may go into a form or into a command the operator is asked to copy.
 */
export function plainHostname(host: string): string {
  const bare = host.trim().toLowerCase().replace(/:\d{1,5}$/, '').replace(/\.$/, '');
  if (bare.length > 253) return '';
  return NAME.test(bare) || IPV6.test(bare) ? bare : '';
}

/**
 * Reads a list of network numbers such as "14061, AS16276". Anything else is reported rather than
 * dropped: a rule that loses its networks matches everyone.
 */
export function parseASNs(text: string): { asns: number[]; invalid: string[] } {
  const asns: number[] = [];
  const invalid: string[] = [];
  for (const item of text.split(',').map((x) => x.trim()).filter(Boolean)) {
    const match = /^(?:as\s*)?(\d{1,10})$/i.exec(item);
    const n = match ? Number(match[1]) : 0;
    if (n >= 1 && n <= 4294967295) asns.push(n);
    else invalid.push(item);
  }
  return { asns, invalid };
}
