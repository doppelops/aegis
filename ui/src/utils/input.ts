import isURL from 'validator/lib/isURL';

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

/** Reports a website address that is one of the site's own domains, which would loop back to Aegis. */
export function pointsAtItself(address: string, hosts: string): boolean {
  try {
    const target = new URL(address.trim()).hostname.toLowerCase();
    return hosts.split(',').some((h) => h.trim().toLowerCase() === target);
  } catch {
    return false;
  }
}

/** Says why a website address cannot work, or returns '' if it can. */
export function websiteAddressProblem(address: string, hosts: string): string {
  // No top-level domain is required: "http://origin:8081" is a normal address on a private network.
  const valid = isURL(address.trim(), {
    protocols: ['http', 'https'],
    require_protocol: true,
    require_valid_protocol: true,
    require_tld: false,
    allow_underscores: true,
    allow_trailing_dot: true,
    disallow_auth: true,
  });
  if (!valid) {
    return 'That website address does not look right. It should be like https://my-site.pages.dev or http://192.168.1.50:8000.';
  }
  if (pointsAtItself(address, hosts)) {
    return 'That is your own domain, so Aegis would send visitors back to itself. Use the address of the server or hosting service behind it.';
  }
  return '';
}
