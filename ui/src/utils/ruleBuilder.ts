import type { RuleConfig } from '../api/configTypes';
import { parseASNs } from './input';

// The guided rule builder turns "When ... then ..." into the rule fields the engine reads, and reads
// them back. Only rules this file would write itself are opened in the builder; anything else (a custom
// score, raw tags, hand-written CEL) stays editable in Advanced exactly as it is in the YAML.

export type CondType = 'ip' | 'datacenter' | 'botsig' | 'asn' | 'country' | 'path' | 'method' | 'ua' | 'mcp_method' | 'mcp_tool';
export type Outcome = 'challenge' | 'block' | 'allow' | 'skip' | 'tag';

export const EMIT_TAG_RE = /^[a-z0-9_.-]+:[a-z0-9_.:-]+$/;

export function emitTagProblem(raw: string, required = false): string {
  const tag = raw.trim();
  if (!tag) return required ? 'Stamp tag: enter a tag like custom:webmcp.' : '';
  if (tag.length > 64) return 'Stamp tag: at most 64 characters.';
  if (!EMIT_TAG_RE.test(tag)) return 'Stamp tag: use namespace:name with lowercase letters, digits, ., _ or - (for example custom:webmcp).';
  return '';
}

export interface Condition {
  type: CondType;
  /** Comma-separated values (a User-Agent condition: one text per line; Bot signature: one of BOT_SIGNATURE_STATES). Unused for datacenter. */
  value: string;
}

export interface RuleDraft {
  conditions: Condition[];
  /** Keep verified search and AI crawlers allowed (adds the !feed:safelist tag). Challenge and Block rules only. */
  keepCrawlers: boolean;
  outcome: Outcome;
  /** Optional tag stamped onto matching requests (required when outcome is 'tag'). */
  emitTag?: string;
  /** Block and Allow only. */
  mode: '' | 'enforce' | 'shadow';
}

/** What Web Bot Auth made of a signed request (needs Protection, Bot signatures to be on). */
export const BOT_SIGNATURE_STATES: { value: string; label: string; words: string }[] = [
  { value: 'verified', label: 'Verified signed bot', words: 'the bot signature is verified' },
  { value: 'invalid', label: 'Invalid signature (possible spoofing)', words: 'the bot signature is invalid' },
  { value: 'expired', label: 'Expired signature', words: 'the bot signature is expired' },
  { value: 'unknown', label: 'Unknown signing directory', words: 'the bot signature comes from an unknown signing directory' },
];

export const CONDITION_OPTIONS: { value: CondType; label: string; placeholder: string; tip: string }[] = [
  { value: 'ip', label: 'IP or CIDR', placeholder: '203.0.113.10, 198.51.100.0/24', tip: 'Exact IPv4/IPv6 addresses or CIDR ranges, separated by commas.' },
  { value: 'datacenter', label: 'Datacenter traffic', placeholder: '', tip: 'Addresses on a cloud/datacenter list (turn one on in Protection → IP lists).' },
  { value: 'botsig', label: 'Bot signature', placeholder: '', tip: 'What Web Bot Auth found on a signed request. Turn it on in Protection, Bot signatures; unsigned requests never match.' },
  { value: 'asn', label: 'Network (ASN)', placeholder: 'AS24651, 14061', tip: 'The network the visitor connects from. AS prefix optional; separate several with commas.' },
  { value: 'country', label: 'Country', placeholder: 'NL, DE', tip: 'Two-letter country codes, separated by commas.' },
  { value: 'path', label: 'Path matches', placeholder: '/deal/*, /api/admin/*', tip: 'Exact paths or /prefix/* patterns, separated by commas.' },
  { value: 'method', label: 'HTTP method', placeholder: 'POST, DELETE', tip: 'Request methods, separated by commas.' },
  { value: 'ua', label: 'User-Agent contains', placeholder: 'Scrapy', tip: 'Any of these texts anywhere in the User-Agent, ignoring capital letters. One text per line.' },
  { value: 'mcp_method', label: 'MCP method', placeholder: 'tools/call', tip: 'The JSON-RPC method of an MCP request (MCP routes only).' },
  { value: 'mcp_tool', label: 'MCP tool', placeholder: 'search_deals', tip: 'The tool an MCP tools/call request names (MCP routes only).' },
];

export const OUTCOME_CHOICES: { value: Outcome; label: string; tip: string }[] = [
  { value: 'challenge', label: 'Challenge (PoW)', tip: 'Ask the visitor for a proof of work. Browsers pass in a moment; scrapers pay for every page.' },
  { value: 'block', label: 'Block (HTTP 403)', tip: 'Refuse the request.' },
  { value: 'allow', label: 'Allow', tip: 'Let the request through and stop checking other rules.' },
  { value: 'skip', label: 'Skip challenge', tip: 'Never challenge this traffic, but still block it if other rules say so.' },
  { value: 'tag', label: 'Tag only (Watch)', tip: 'Stamp a searchable tag without blocking or challenging. View in Events or match in later rules and pacing.' },
];

const list = (s: string) => s.split(',').map((x) => x.trim()).filter(Boolean);
// A User-Agent text can hold commas, so User-Agent conditions take one text per line.
const lines = (s: string) => s.split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
const q = (s: string) => JSON.stringify(s);
const celList = (xs: string[]) => (xs.length === 1 ? null : `[${xs.map(q).join(', ')}]`);

export function emptyDraft(outcome: Outcome = 'challenge'): RuleDraft {
  return { conditions: [{ type: 'path', value: '' }], keepCrawlers: outcome === 'challenge' || outcome === 'block', outcome, emitTag: '', mode: '' };
}

/** What a Challenge rule adds to the score: enough to reach the proof-of-work threshold, never less than 40. */
export function challengeWeight(powThreshold?: number): number {
  return Math.max(40, powThreshold ?? 40);
}

function values(draft: RuleDraft, type: CondType): string[] {
  const out: string[] = [];
  for (const c of draft.conditions) if (c.type === type) out.push(...(type === 'ua' ? lines(c.value) : list(c.value)));
  return Array.from(new Set(out));
}

/** Plain-language reason the draft cannot be saved, or '' if it can. */
export function draftProblem(draft: RuleDraft): string {
  if (draft.conditions.length === 0) return 'Add at least one condition.';
  if (new Set(draft.conditions.filter((c) => c.type === 'botsig').map((c) => c.value)).size > 1) {
    return 'Bot signature: a request has only one result, so pick one.';
  }
  for (const c of draft.conditions) {
    const label = CONDITION_OPTIONS.find((o) => o.value === c.type)?.label ?? c.type;
    if (c.type === 'datacenter') continue;
    if (c.type === 'botsig') {
      if (!BOT_SIGNATURE_STATES.some((st) => st.value === c.value)) return 'Bot signature: choose a result.';
      continue;
    }
    if (c.type === 'ip') {
      const ips = list(c.value);
      if (ips.length === 0) return 'IP or CIDR: enter an IP address or CIDR range.';
      const bad = ips.filter((x) => !/^[0-9a-fA-F:.]+(\/\d{1,3})?$/.test(x));
      if (bad.length) return `IP or CIDR: "${bad.join(', ')}" does not look like an IP or CIDR.`;
    } else if (c.type === 'asn') {
      const { asns, invalid } = parseASNs(c.value);
      if (invalid.length) return `Network (ASN): "${invalid.join(', ')}" is not a network number (try AS24651).`;
      if (asns.length === 0) return `${label}: enter a value.`;
    } else if (c.type === 'country') {
      const bad = list(c.value).filter((x) => !/^[A-Za-z]{2}$/.test(x));
      if (bad.length) return `Country: "${bad.join(', ')}" is not a two-letter code (try NL).`;
      if (list(c.value).length === 0) return `${label}: enter a value.`;
    } else if (c.type === 'path') {
      const bad = list(c.value).filter((x) => !x.startsWith('/'));
      if (bad.length) return `Path matches: "${bad.join(', ')}" must start with / (try /deal/*).`;
      if (list(c.value).length === 0) return `${label}: enter a value.`;
    } else if (c.type === 'method') {
      if (list(c.value).length === 0) return `${label}: enter a value.`;
    } else if (lines(c.value).length === 0) {
      return `${label}: enter a value.`;
    }
  }
  return emitTagProblem(draft.emitTag ?? '', draft.outcome === 'tag');
}

/** The engine's fields for a draft (no id). Call draftProblem first. */
export function compileDraft(draft: RuleDraft, powThreshold?: number): Omit<RuleConfig, 'id'> {
  const r: Omit<RuleConfig, 'id'> = {};
  const paths = values(draft, 'path');
  if (paths.length) r.paths = paths;
  const methods = values(draft, 'method').map((m) => m.toUpperCase());
  if (methods.length) r.methods = methods;
  const asns = parseASNs(values(draft, 'asn').join(',')).asns;
  if (asns.length) r.asn = Array.from(new Set(asns));
  const tags: string[] = [];
  if (draft.conditions.some((c) => c.type === 'datacenter')) tags.push('feed:datacenter');
  const sig = draft.conditions.find((c) => c.type === 'botsig');
  if (sig) tags.push(`web_bot_auth:${sig.value}`);
  if (draft.keepCrawlers && (draft.outcome === 'challenge' || draft.outcome === 'block')) tags.push('!feed:safelist');
  if (tags.length) r.tags = tags;

  const parts: string[] = [];
  const ips = values(draft, 'ip');
  if (ips.length) {
    parts.push(ips.map((ip) => (ip.includes('/') ? `in_cidr(req.ip, ${q(ip)})` : `req.ip == ${q(ip)}`)).join(' || '));
  }
  const countries = values(draft, 'country').map((c) => c.toUpperCase());
  if (countries.length) parts.push(countries.length === 1 ? `req.country == ${q(countries[0])}` : `req.country in ${celList(countries)}`);
  const uas = values(draft, 'ua').map((u) => u.toLowerCase());
  if (uas.length) parts.push(uas.map((u) => `req.ua.lowerAscii().contains(${q(u)})`).join(' || '));
  for (const [type, field] of [['mcp_method', 'req.mcp_method'], ['mcp_tool', 'req.mcp_tool']] as const) {
    const vs = values(draft, type);
    if (vs.length) parts.push(vs.length === 1 ? `${field} == ${q(vs[0])}` : `${field} in ${celList(vs)}`);
  }
  if (parts.length) r.cel = parts.map((p) => `(${p})`).join(' && ');

  switch (draft.outcome) {
    case 'challenge':
      r.weight = challengeWeight(powThreshold);
      break;
    case 'block':
      r.action = 'deny';
      break;
    case 'allow':
      r.action = 'allow';
      break;
    case 'skip':
      r.action = 'skip_challenge';
      break;
    case 'tag':
      break;
  }
  const emitTag = draft.emitTag?.trim();
  if (emitTag) r.emit_tag = emitTag;
  if ((draft.outcome === 'block' || draft.outcome === 'allow') && draft.mode) r.mode = draft.mode;
  return r;
}

// Equal whatever order the keys are in (a YAML file may list them any way).
const canon = (v: object) => JSON.stringify(Object.fromEntries(Object.entries(v).sort(([a], [b]) => a.localeCompare(b))));
const same = (a: object, b: object) => canon(a) === canon(b);

/** Splits `(a) && (b)` at the top level, honouring quoted text. Returns null if it is not that shape. */
function splitParts(cel: string): string[] | null {
  const parts: string[] = [];
  let depth = 0;
  let inStr = false;
  let start = 0;
  for (let i = 0; i < cel.length; i++) {
    const ch = cel[i];
    if (inStr) {
      if (ch === '\\') i++;
      else if (ch === '"') inStr = false;
    } else if (ch === '"') {
      inStr = true;
    } else if (ch === '(') {
      depth++;
    } else if (ch === ')' && --depth === 0) {
      const last = i === cel.length - 1;
      if (!last && !cel.startsWith(' && (', i + 1)) return null;
      parts.push(cel.slice(start + 1, i));
      start = i + 5;
      i += 4;
    }
  }
  return depth === 0 && !inStr && parts.length > 0 ? parts : null;
}

function parseStrings(src: string): string[] | null {
  try {
    const v = JSON.parse(src);
    return Array.isArray(v) && v.every((x) => typeof x === 'string') ? v : typeof v === 'string' ? [v] : null;
  } catch {
    return null;
  }
}

function parsePart(part: string): Condition | null {
  if (part.startsWith('req.ip == ') || part.startsWith('in_cidr(req.ip, ')) {
    const pieces = part.split(' || ');
    const vs: string[] = [];
    for (const piece of pieces) {
      const eq = /^req\.ip == (".*")$/.exec(piece);
      const cidr = /^in_cidr\(req\.ip, (".*")\)$/.exec(piece);
      const v = eq ? parseStrings(eq[1]) : cidr ? parseStrings(cidr[1]) : null;
      if (!v) return null;
      vs.push(v[0]);
    }
    return { type: 'ip', value: vs.join(', ') };
  }
  let m = /^req\.country (?:== (".*")|in (\[.*\]))$/.exec(part);
  if (m) return { type: 'country', value: (parseStrings(m[1] ?? m[2]) ?? []).join(', ') };
  m = /^req\.(mcp_method|mcp_tool) (?:== (".*")|in (\[.*\]))$/.exec(part);
  if (m) return { type: m[1] as CondType, value: (parseStrings(m[2] ?? m[3]) ?? []).join(', ') };
  if (part.startsWith('req.ua.lowerAscii().contains(')) {
    const calls = part.split(' || ');
    const vs: string[] = [];
    // A User-Agent text may itself contain " || ", so only accept the shape if every piece parses.
    for (const call of calls) {
      const mm = /^req\.ua\.lowerAscii\(\)\.contains\((".*")\)$/.exec(call);
      const v = mm ? parseStrings(mm[1]) : null;
      if (!v) return null;
      vs.push(v[0]);
    }
    return { type: 'ua', value: vs.join('\n') };
  }
  return null;
}

/** Reads a rule back into the builder, or returns null if the builder would not write exactly this rule. */
export function parseRule(rule: RuleConfig): RuleDraft | null {
  const conditions: Condition[] = [];
  if (rule.paths?.length) conditions.push({ type: 'path', value: rule.paths.join(', ') });
  if (rule.methods?.length) conditions.push({ type: 'method', value: rule.methods.join(', ') });
  if (rule.asn?.length) conditions.push({ type: 'asn', value: rule.asn.map((a) => `AS${a}`).join(', ') });
  const tags = rule.tags ?? [];
  if (tags.includes('feed:datacenter')) conditions.push({ type: 'datacenter', value: '' });
  const sigTags = tags.filter((t) => BOT_SIGNATURE_STATES.some((st) => t === `web_bot_auth:${st.value}`));
  if (sigTags.length === 1) conditions.push({ type: 'botsig', value: sigTags[0].slice('web_bot_auth:'.length) });
  if (rule.cel) {
    const parts = splitParts(rule.cel);
    if (!parts) return null;
    for (const p of parts) {
      const c = parsePart(p);
      if (!c) return null;
      conditions.push(c);
    }
  }
  let outcome: Outcome;
  if (rule.action === 'deny') outcome = 'block';
  else if (rule.action === 'allow') outcome = 'allow';
  else if (rule.action === 'skip_challenge') outcome = 'skip';
  else if (!rule.action && !rule.weight && rule.emit_tag) outcome = 'tag';
  else if (!rule.action && rule.weight !== undefined) outcome = 'challenge';
  else return null;
  const draft: RuleDraft = {
    conditions,
    keepCrawlers: tags.includes('!feed:safelist'),
    outcome,
    emitTag: rule.emit_tag ?? '',
    mode: rule.mode === 'enforce' || rule.mode === 'shadow' ? rule.mode : '',
  };
  // Only a rule the builder would write itself opens in it. A Challenge keeps the score it has until it is saved again.
  return conditions.length > 0 && same(compileDraft(draft, outcome === 'challenge' ? rule.weight : undefined), withoutId(rule)) ? draft : null;
}

function withoutId(rule: RuleConfig): Omit<RuleConfig, 'id'> {
  const { id: _id, ...rest } = rule;
  void _id;
  return rest;
}

const CONDITION_WORDS: Record<CondType, (v: string[]) => string> = {
  ip: (v) => `the IP is ${v.join(' or ')}`,
  datacenter: () => 'the visitor is on a datacenter or cloud network',
  botsig: (v) => BOT_SIGNATURE_STATES.find((st) => st.value === v[0])?.words ?? 'the bot signature is (choose a result)',
  asn: (v) => `the network is ${v.join(' or ')}`,
  country: (v) => `the country is ${v.join(' or ')}`,
  path: (v) => `the path matches ${v.join(' or ')}`,
  method: (v) => `the method is ${v.join(' or ')}`,
  ua: (v) => `the User-Agent contains ${v.map((x) => `"${x}"`).join(' or ')}`,
  mcp_method: (v) => `the MCP method is ${v.join(' or ')}`,
  mcp_tool: (v) => `the MCP tool is ${v.join(' or ')}`,
};

const OUTCOME_WORDS: Record<Outcome, string> = {
  challenge: 'Challenge (proof of work)',
  block: 'Block (HTTP 403)',
  allow: 'Allow',
  skip: 'Skip challenges',
  tag: 'Tag only (watch)',
};

/** One sentence that says what the rule does. */
export function summarizeDraft(draft: RuleDraft): string {
  const seen = new Set<CondType>();
  const phrases: string[] = [];
  for (const c of draft.conditions) {
    if (seen.has(c.type)) continue;
    seen.add(c.type);
    const vs = c.type === 'datacenter' ? [] : values(draft, c.type);
    if (c.type !== 'datacenter' && vs.length === 0) continue;
    phrases.push(CONDITION_WORDS[c.type](c.type === 'asn' ? vs.map((v) => (/^as/i.test(v) ? v.toUpperCase() : `AS${v}`)) : vs));
  }
  const when = phrases.length ? `When ${phrases.join(' and ')}` : 'When (add a condition)';
  const keep = draft.keepCrawlers && (draft.outcome === 'challenge' || draft.outcome === 'block') ? ', keeping verified crawlers allowed' : '';
  const mode = (draft.outcome === 'block' || draft.outcome === 'allow') && draft.mode ? ` (${draft.mode === 'shadow' ? 'watch only' : 'enforce'})` : '';
  const tag = draft.emitTag?.trim();
  const stamped = draft.outcome === 'tag' ? (tag ? ` as "${tag}"` : '') : tag ? ` and tag "${tag}"` : '';
  return `${when}: ${OUTCOME_WORDS[draft.outcome]}${stamped}${mode}${keep}.`;
}

/** A readable, unique rule id for a draft, like "challenge-as24651". */
export function suggestRuleId(draft: RuleDraft, taken: string[]): string {
  const bits: string[] = [{ challenge: 'challenge', block: 'block', allow: 'allow', skip: 'skip-challenge', tag: 'tag' }[draft.outcome]];
  for (const c of draft.conditions) {
    const first = c.type === 'datacenter' ? 'datacenter' : (c.type === 'ua' ? lines(c.value)[0] : list(c.value)[0]) ?? '';
    if (first) bits.push(first);
  }
  const base =
    bits
      .join('-')
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 48) || 'rule';
  let id = base;
  for (let n = 2; taken.includes(id); n++) id = `${base}-${n}`;
  return id;
}
