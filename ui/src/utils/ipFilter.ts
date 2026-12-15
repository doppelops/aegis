// Pure IP/CIDR parsing and prefix matching so Live mode and server-side ?ip= history queries agree.

function parseIPv4(s: string): bigint | null {
  const parts = s.split('.');
  if (parts.length !== 4) return null;
  let val = 0n;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p) || (p.length > 1 && p.startsWith('0'))) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    val = (val << 8n) | BigInt(n);
  }
  return val;
}

function parseIPv6(s: string): bigint | null {
  if (!s.includes(':') || s.includes('%')) return null;
  // Support IPv4-embedded suffix like ::ffff:192.0.2.1
  let work = s;
  const lastColon = work.lastIndexOf(':');
  if (lastColon >= 0 && work.slice(lastColon + 1).includes('.')) {
    const v4 = parseIPv4(work.slice(lastColon + 1));
    if (v4 === null) return null;
    const hi = Number((v4 >> 16n) & 0xffffn).toString(16);
    const lo = Number(v4 & 0xffffn).toString(16);
    work = `${work.slice(0, lastColon)}:${hi}:${lo}`;
  }
  const halves = work.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  if (halves.length === 1 && left.length !== 8) return null;
  if (halves.length === 2 && left.length + right.length >= 8) return null;
  const groups = [...left, ...Array<string>(8 - left.length - right.length).fill('0'), ...right];
  let val = 0n;
  for (const g of groups) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
    val = (val << 16n) | BigInt(parseInt(g, 16));
  }
  return val;
}

interface ParsedAddr {
  v6: boolean;
  val: bigint;
}

function parseAddr(raw: string): ParsedAddr | null {
  const v4 = parseIPv4(raw);
  if (v4 !== null) return { v6: false, val: v4 };
  const v6 = parseIPv6(raw);
  if (v6 === null) return null;
  // Unmap ::ffff:a.b.c.d to IPv4 so IPv4 filters match IPv4-mapped IPv6 addresses.
  if (v6 >> 32n === 0xffffn) return { v6: false, val: v6 & 0xffffffffn };
  return { v6: true, val: v6 };
}

interface ParsedFilter {
  v6: boolean;
  net: bigint;
  bits: number;
}

function parseFilter(raw: string): ParsedFilter | null {
  const s = raw.trim();
  if (!s) return null;
  const slash = s.indexOf('/');
  if (slash < 0) {
    const a = parseAddr(s);
    return a ? { v6: a.v6, net: a.val, bits: a.v6 ? 128 : 32 } : null;
  }
  const addrPart = s.slice(0, slash);
  const bitsPart = s.slice(slash + 1);
  if (!/^\d{1,3}$/.test(bitsPart)) return null;
  const bits = Number(bitsPart);
  const v4 = parseIPv4(addrPart);
  if (v4 !== null) {
    if (bits < 0 || bits > 32) return null;
    return { v6: false, net: v4, bits };
  }
  const v6 = parseIPv6(addrPart);
  if (v6 === null || bits < 0 || bits > 128) return null;
  if (v6 >> 32n === 0xffffn) {
    if (bits < 96) return null;
    return { v6: false, net: v6 & 0xffffffffn, bits: bits - 96 };
  }
  return { v6: true, net: v6, bits };
}

/** Returns the normalized IP or CIDR if raw is a valid IPv4/IPv6 address or CIDR (optional ip: prefix), else null. */
export function parseIPOrCIDR(raw: string): string | null {
  const trimmed = raw.trim();
  const s = trimmed.toLowerCase().startsWith('ip:') ? trimmed.slice(3).trim() : trimmed;
  if (!s || !parseFilter(s)) return null;
  return s;
}

/** Reports whether clientIP falls inside filter (an exact IP or CIDR prefix). */
export function ipInFilter(clientIP: string | undefined, filter: string): boolean {
  if (!clientIP) return false;
  const a = parseAddr(clientIP.trim());
  const f = parseFilter(filter);
  if (!a || !f || a.v6 !== f.v6) return false;
  const width = f.v6 ? 128n : 32n;
  const shift = width - BigInt(f.bits);
  if (shift === width) return true;
  return (a.val >> shift) === (f.net >> shift);
}
