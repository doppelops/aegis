import { CreationOptionsEnvelope, RequestOptionsEnvelope } from '../utils/webauthn';

export interface NodeStatus {
  ready: boolean;
  version?: string;
  commit?: string;
  mode: string;
  enforcement: string;
  routes: number;
  uptime_seconds: number;
  route_activity?: RouteActivity[];
  unmatched?: { requests: number; hosts: UnmatchedHost[] };
  integrations?: IntegrationsStatus;
}

export interface CloudflareZoneStatus {
  name?: string;
  zone_id: string;
  hosts?: string[];
}

export interface CloudflareStatus {
  enabled: boolean;
  token_set: boolean;
  zones?: CloudflareZoneStatus[];
}

export interface IntegrationsStatus {
  cloudflare: CloudflareStatus;
}

export interface IntegrationCheckStep {
  name: string;
  ok: boolean;
  detail?: string;
}

export interface IntegrationCheck {
  name: string;
  ok: boolean;
  steps: IntegrationCheckStep[];
}

export interface CloudflareExportItem {
  ip: string;
  comment?: string;
}

export interface CloudflareExportRule {
  description: string;
  expression: string;
  action: string;
}

export interface CloudflareExportSkip {
  key: string;
  reason: string;
}

export interface CloudflareExport {
  generated_at: string;
  list_name: string;
  items: CloudflareExportItem[];
  asns?: number[];
  rules: CloudflareExportRule[];
  skipped?: CloudflareExportSkip[];
  truncated: number;
}

export type DomainStatus =
  | 'unmatched'
  | 'catch_all'
  | 'not_set_up'
  | 'no_traffic'
  | 'watch_only'
  | 'protected';

export interface DomainHostname {
  host: string;
  site?: string;
  status: DomainStatus;
  requests: number;
  challenged: number;
  blocked: number;
  last_seen?: string;
}

export interface DomainGroup {
  domain: string;
  status: DomainStatus;
  cloudflare: boolean;
  hostnames: DomainHostname[];
}

export interface DomainsReport {
  since: string;
  until: string;
  catch_all?: string;
  domains: DomainGroup[];
  truncated: number;
}

export type AgentProtocol = 'mcp' | 'a2a' | 'agent' | 'discovery';

export interface AgentMethodRow {
  protocol: AgentProtocol;
  method: string;
  tool?: string;
  requests: number;
  errors: number;
  denied: number;
  avg_ms: number;
  last_seen: string;
}

export interface AgentCallerRow {
  name: string;
  signature_agent?: string;
  verified: boolean;
  asn: number;
  asn_org?: string;
  requests: number;
  denied: number;
  last_seen: string;
}

export interface SignatureAgentRow {
  agent: string;
  trusted: boolean;
  verified: number;
  unverified: number;
  first_seen: string;
  last_seen: string;
}

export interface TrafficRow {
  class: string;
  requests: number;
  verified: number;
}

export interface AgentSummary {
  since: string;
  traffic?: TrafficRow[];
  protocols: Partial<Record<AgentProtocol, number>>;
  methods: AgentMethodRow[];
  callers: AgentCallerRow[];
  signature_agents: SignatureAgentRow[];
}

export interface RouteActivity {
  name: string;
  hosts: string[];
  mode: string;
  requests: number;
  last_request_at?: string;
}

export interface UnmatchedHost {
  host: string;
  requests: number;
  last_request_at: string;
}

export interface SiteCheck {
  host: string;
  route: string;
  url: string;
  behind_aegis: boolean;
  http_status?: number;
  answered_by_aegis: boolean;
  this_instance: boolean;
  mode?: string;
  problems: string[];
  seen?: { host: string; route: string; profile: string; peer: string; trusted_peer: boolean; client_ip: string; at: string };
}

/** Formats an ISO time as a short "5m ago" style age; "never" when unset. */
export function formatAge(iso: string | undefined, now: number = Date.now()): string {
  if (!iso) return 'never';
  const secs = Math.max(0, Math.round((now - new Date(iso).getTime()) / 1000));
  if (secs < 60) return `${secs}s ago`;
  if (secs < 3600) return `${Math.round(secs / 60)}m ago`;
  if (secs < 86400) return `${Math.round(secs / 3600)}h ago`;
  return `${Math.round(secs / 86400)}d ago`;
}

export type PluginCategory = 'system' | 'protection' | 'integrations';
export type PluginStatus = 'ok' | 'observe' | 'off' | 'warn' | 'error';
export type PluginFieldKind = 'mode' | 'bool' | 'int' | 'select' | 'string' | 'multi_select' | 'string_list' | 'table';

export type PluginScalar = string | number | boolean | string[] | null;
export type PluginTableRow = Record<string, PluginScalar>;

export interface PluginColumn {
  key: string;
  label: string;
  help?: string;
  kind: Exclude<PluginFieldKind, 'table'>;
  default?: PluginScalar;
  options?: { value: string; label: string }[];
  min?: number;
  max?: number;
  unit?: string;
}

export interface PluginMetric {
  label: string;
  value: string;
  detail?: string;
  events_tag?: string;
  secondary?: boolean;
}

export interface PluginField {
  key: string;
  label: string;
  help?: string;
  kind: PluginFieldKind;
  value: PluginScalar | PluginTableRow[];
  options?: { value: string; label: string }[];
  columns?: PluginColumn[];
  min?: number;
  max?: number;
  /** Shown after a number, e.g. "h" or "items". */
  unit?: string;
  /** Fields with the same group are shown together under it. */
  group?: string;
  read_only?: boolean;
}

export interface PluginAction {
  id: string;
  label: string;
  help?: string;
  confirm?: string;
}

/** One plugin's card on the Add-ons page (GET /api/v1/plugins). */
export interface PluginPanel {
  id: string;
  title: string;
  summary?: string;
  category: PluginCategory;
  order: number;
  status: PluginStatus;
  badge?: string;
  events_tag?: string;
  metrics: PluginMetric[];
  fields: PluginField[];
  actions: PluginAction[];
  writable: boolean;
  read_only_reason?: string;
}

export interface PluginActionResult {
  ok: boolean;
  message: string;
  state?: PluginPanel;
}

/** A code step challenge.step_up.code accepts: the built-in "digits", or one a plugin added. */
export interface CodeStepInfo {
  id: string;
  label: string;
  summary?: string;
}

export interface Capabilities {
  api_version: string;
  writable: boolean;
  config_writable: boolean;
  managed_secrets?: boolean;
  scopes: string[];
  endpoints: string[];
  /** Absent from an Aegis that predates it. */
  code_steps?: CodeStepInfo[];
}

export interface CloudflareConnectionRequest {
  enabled: boolean;
  api_token?: string;
  clear_api_token?: boolean;
  account_id?: string;
}

export interface AlertWebhookRequest {
  name: string;
  url?: string;
  format?: 'json' | 'slack' | 'discord';
  triggers?: string[];
  threshold?: number;
  window?: string;
  cooldown?: string;
  allow_insecure_http?: boolean;
}

export interface StoredDecision {
  scope: 'ip' | 'prefix' | 'asn' | 'ja4' | 'header_fp' | 'ua' | 'country';
  key: string;
  action: string;
  reason?: string;
  automated?: boolean;
  created_at: string;
  expires_at?: string;
}

export interface AegisEvent {
  _seq?: number;
  kind: string;
  timestamp: string;
  /** What kind of client the request looked like; see utils/traffic.ts. */
  traffic?: string;
  client_ip?: string;
  prefix?: string;
  asn?: number;
  asn_org?: string;
  datacenter?: boolean;
  country?: string;
  ja4?: string;
  header_fp?: string;
  route?: string;
  host?: string;
  method?: string;
  path?: string;
  /** Only when events.record_requests is on, like method and path. */
  user_agent?: string;
  referer?: string;
  /** What was sent back; only when events.record_requests is on. */
  status_code?: number;
  latency_ms?: number;
  response_bytes?: number;
  content_type?: string;
  action?: string;
  mode?: string;
  score: number;
  reason?: string;
  token_id?: string;
  /** How the request was judged and routed (always kept). */
  profile?: string;
  protocol?: string;
  verified?: boolean;
  verified_caller?: string;
  entity_id?: string;
  entity_kind?: 'crawler' | 'agent' | 'cluster' | 'visitor';
  entity_label?: string;
  tags?: string[];
  pass_tier?: string;
  /** More request details; only when events.record_requests is on, like method and path. */
  http_proto?: string;
  mcp_method?: string;
  mcp_tool?: string;
  /** The primary language tag only (en-US), never the whole list. */
  accept_language?: string;
  sec_fetch_site?: string;
  sec_fetch_mode?: string;
  request_bytes?: number;
  tls_sni?: string;
}

export interface SummaryWebStats {
  total: number;
  allowed: number;
  challenged: number;
  challenge_solved: number;
  challenge_failed: number;
  denied: number;
  replayed: number;
  challenge_stop_rate: number;
  datacenter_requests: number;
  datacenter_blocked: number;
}

export interface SummaryRouterStats {
  firewall_drops: number;
  unique_ips: number;
}

export interface SummaryMethod {
  id: string;
  label: string;
  blocked: number;
  observed: number;
  kind: string;
}

export interface SummaryASN {
  asn: number;
  asn_org?: string;
  datacenter?: boolean;
  total: number;
  blocked: number;
  challenged: number;
}

export interface SummaryCountry {
  country: string;
  total: number;
  blocked: number;
  challenged: number;
}

export interface SummaryHost {
  host: string;
  allowed: number;
  challenged: number;
  blocked: number;
}

export interface SummaryPath {
  path: string;
  allowed: number;
  challenged: number;
  blocked: number;
  top_reason?: string;
  human_risk_hits?: number;
}

export interface SummaryTimelineBucket {
  bucket: string;
  allowed: number;
  challenged: number;
  blocked: number;
  router_drops: number;
}

export interface ProtectionSummary {
  since: string;
  until: string;
  truncated: boolean;
  web: SummaryWebStats;
  router: SummaryRouterStats;
  methods: SummaryMethod[];
  top_asns: SummaryASN[];
  top_countries: SummaryCountry[];
  top_hosts: SummaryHost[];
  top_paths?: SummaryPath[];
  timeline: SummaryTimelineBucket[];
}

export const CANONICAL_EVENT_KINDS = [
  'request.allowed',
  'request.denied',
  'challenge.issued',
  'challenge.solved',
  'challenge.failed',
  'token.binding_mismatch',
  'token.replayed',
  'verify.probe',
  'firewall.drop',
] as const;

export interface EventQueryParams {
  since?: string;
  until?: string;
  kinds?: string[];
  host?: string;
  /** stopped, challenged, blocked, dropped, watched or allowed (see utils/outcome.ts). */
  outcome?: string;
  datacenter?: boolean;
  /** Signal tag prefix (case-insensitive), e.g. behavior: or feed:datacenter. */
  tag?: string;
  /** Client IP address or CIDR prefix (e.g. 203.0.113.10 or 2600:6c67:80::/56). */
  ip?: string;
  /** HTTP header-shape fingerprint prefix (case-insensitive). */
  header_fp?: string;
  /** Exact entity ID (crawler:applebot, visitor:203.0.113.9, ...). */
  entity?: string;
  /** Request path or prefix starting with / (e.g. /sign-in, /fare-trends/*, or /). */
  path?: string;
  limit?: number;
}

export interface EventCount {
  minute: string;
  kind: string;
  host?: string;
  count: number;
}

export interface EventCountsResponse {
  since: string;
  until: string;
  counts: EventCount[];
}

export interface EventHistoryStats {
  backend: string;
  disk_bytes?: number;
  web_events: number;
  web_max_events?: number;
  ingested_events: number;
  ingested_max_events?: number;
  ingested_enabled: boolean;
  oldest_web?: string;
  oldest_ingested?: string;
}

export interface PruneEventsRequest {
  scope?: 'ingested' | 'all';
  older_than?: string;
  include_counts?: boolean;
  compact?: boolean;
}

export interface PruneEventsResult {
  deleted_events: number;
  deleted_counts: number;
  bytes_before?: number;
  bytes_after?: number;
  compacted?: boolean;
  compact_error?: string;
  backend: string;
}

export interface ExplainRequest {
  client_ip: string;
  method?: string;
  path?: string;
  host?: string;
  user_agent?: string;
  asn?: number;
  country?: string;
  ja4?: string;
  header_fp?: string;
  route?: string;
  profile?: string;
  headers?: Record<string, string>;
}

export interface AuditEntry {
  provider: string;
  rule_id?: string;
  reason?: string;
  error?: string;
  tags?: string[];
  delta: number;
  action?: string;
}

export interface DecisionResult {
  action: string;
  mode: string;
  score: number;
  difficulty?: number;
  reason?: string;
  evaluated_at?: string;
  audit?: AuditEntry[] | null;
}

export interface ValidateConfigResponse {
  valid: boolean;
  error?: string;
  warnings?: string[];
}

export interface ApplyConfigResponse {
  applied: boolean;
  error?: string;
  warnings?: string[];
}

export interface PasskeySummary {
  id: string;
  label: string;
  created_at: string;
  last_used_at?: string;
}

export interface AuthMethods {
  password: boolean;
  username_required: boolean;
  oidc: boolean;
  oidc_label?: string;
  passkey: boolean;
}

export interface AuthState {
  auth_required: boolean;
  authenticated: boolean;
  user?: string;
  role?: 'admin' | 'read-only';
  via?: string;
  methods?: AuthMethods;
  /** Optional name and environment (prod, staging, dev, test) the operator gave this Aegis. */
  instance_name?: string;
  instance_env?: string;
}

export class APIError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function reqJSON<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, { credentials: 'same-origin', ...init });
  if (res.status === 204) {
    return undefined as T;
  }
  const text = await res.text();
  let parsed: unknown = undefined;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = { error: text };
    }
  }
  if (!res.ok) {
    const msg =
      typeof parsed === 'object' && parsed !== null && 'error' in parsed && typeof (parsed as { error: unknown }).error === 'string'
        ? (parsed as { error: string }).error
        : `HTTP ${res.status}`;
    throw new APIError(res.status, msg);
  }
  return parsed as T;
}

export const api = {
  getAuth: () => reqJSON<AuthState>('/auth/me'),
  login: (password: string, username?: string) =>
    reqJSON<AuthState>('/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(username ? { username, password } : { password }),
    }),
  logout: () => reqJSON<void>('/auth/logout', { method: 'POST' }),
  listPasskeys: () => reqJSON<{ passkeys: PasskeySummary[] }>('/auth/passkeys'),
  deletePasskey: (id: string) => reqJSON<void>(`/auth/passkeys?id=${encodeURIComponent(id)}`, { method: 'DELETE' }),
  beginPasskeyRegister: (password: string) =>
    reqJSON<CreationOptionsEnvelope>('/auth/passkey/register/begin', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password }),
    }),
  finishPasskeyRegister: (attestation: unknown, label?: string) => {
    const qs = label?.trim() ? `?label=${encodeURIComponent(label.trim())}` : '';
    return reqJSON<PasskeySummary>(`/auth/passkey/register/finish${qs}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(attestation),
    });
  },
  beginPasskeyLogin: () => reqJSON<RequestOptionsEnvelope>('/auth/passkey/login/begin', { method: 'POST' }),
  finishPasskeyLogin: (assertion: unknown) =>
    reqJSON<AuthState>('/auth/passkey/login/finish', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(assertion),
    }),

  getStatus: () => reqJSON<NodeStatus>('/api/v1/status'),
  getCapabilities: () => reqJSON<Capabilities>('/api/v1/capabilities'),
  getEvents: (limit = 200) => reqJSON<{ events: AegisEvent[] }>(`/api/v1/events?limit=${limit}`),
  queryEvents: (params: EventQueryParams, signal?: AbortSignal) => {
    const qs = new URLSearchParams();
    if (params.since) qs.set('since', params.since);
    if (params.until) qs.set('until', params.until);
    if (params.kinds && params.kinds.length > 0) qs.set('kind', params.kinds.join(','));
    if (params.host) qs.set('host', params.host);
    if (params.outcome) qs.set('outcome', params.outcome);
    if (params.datacenter) qs.set('datacenter', 'true');
    if (params.tag) qs.set('tag', params.tag);
    if (params.ip) qs.set('ip', params.ip);
    if (params.header_fp) qs.set('header_fp', params.header_fp);
    if (params.entity) qs.set('entity', params.entity);
    if (params.path) qs.set('path', params.path);
    if (params.limit !== undefined) qs.set('limit', String(params.limit));
    const suffix = qs.toString();
    return reqJSON<{ events: AegisEvent[] }>(`/api/v1/events${suffix ? `?${suffix}` : ''}`, { signal });
  },
  getEventCounts: (params: Omit<EventQueryParams, 'limit'>, signal?: AbortSignal) => {
    const qs = new URLSearchParams();
    if (params.since) qs.set('since', params.since);
    if (params.until) qs.set('until', params.until);
    if (params.kinds && params.kinds.length > 0) qs.set('kind', params.kinds.join(','));
    if (params.host) qs.set('host', params.host);
    const suffix = qs.toString();
    return reqJSON<EventCountsResponse>(`/api/v1/events/counts${suffix ? `?${suffix}` : ''}`, { signal });
  },
  getEventSummary: (params: { since?: string; until?: string; host?: string; route?: string }, signal?: AbortSignal) => {
    const qs = new URLSearchParams();
    if (params.since) qs.set('since', params.since);
    if (params.until) qs.set('until', params.until);
    if (params.host) qs.set('host', params.host);
    if (params.route) qs.set('route', params.route);
    const suffix = qs.toString();
    return reqJSON<ProtectionSummary>(`/api/v1/events/summary${suffix ? `?${suffix}` : ''}`, { signal });
  },
  getEventStats: (signal?: AbortSignal) => reqJSON<EventHistoryStats>('/api/v1/events/stats', { signal }),
  pruneEvents: (payload: PruneEventsRequest) =>
    reqJSON<PruneEventsResult>('/api/v1/events/prune', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  getDecisions: () => reqJSON<{ decisions: StoredDecision[] }>('/api/v1/decisions'),
  addDecision: (payload: { scope: string; key: string; action: 'deny' | 'pow' | 'allow'; ttl?: string; reason?: string }) =>
    reqJSON<StoredDecision>('/api/v1/decisions', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  deleteDecision: (scope: string, key: string) =>
    reqJSON<void>(`/api/v1/decisions?scope=${encodeURIComponent(scope)}&key=${encodeURIComponent(key)}`, {
      method: 'DELETE',
    }),
  explain: (payload: ExplainRequest) =>
    reqJSON<DecisionResult>('/api/v1/explain', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  checkSite: (host: string) =>
    reqJSON<SiteCheck>('/api/v1/check', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ host }),
    }),
  testIntegration: (name: 'cloudflare') =>
    reqJSON<IntegrationCheck>('/api/v1/integrations/test', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name }),
    }),
  getCloudflareExport: (params?: { manualOnly?: boolean; listName?: string }, signal?: AbortSignal) => {
    const qs = new URLSearchParams({ format: 'json' });
    if (params?.manualOnly) qs.set('manual_only', 'true');
    if (params?.listName) qs.set('list_name', params.listName);
    return reqJSON<CloudflareExport>(`/api/v1/export/cloudflare?${qs.toString()}`, { signal });
  },
  /** The plugins' panels; none (an empty list) from an Aegis that has no plugins or predates them. */
  getPlugins: async (signal?: AbortSignal): Promise<PluginPanel[]> => {
    try {
      return (await reqJSON<{ plugins: PluginPanel[] | null }>('/api/v1/plugins', { signal })).plugins ?? [];
    } catch (err) {
      if (err instanceof APIError && err.status === 404) return [];
      throw err;
    }
  },
  updatePlugin: (id: string, values: Record<string, PluginField['value']>) =>
    reqJSON<PluginPanel>(`/api/v1/plugins/${encodeURIComponent(id)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ values }),
    }),
  invokePluginAction: (id: string, action: string) =>
    reqJSON<PluginActionResult>(`/api/v1/plugins/${encodeURIComponent(id)}/actions/${encodeURIComponent(action)}`, { method: 'POST' }),
  getAgentsSummary: (signal?: AbortSignal) => reqJSON<AgentSummary>('/api/v1/agents/summary', { signal }),
  getDomains: (params?: { since?: string; until?: string }, signal?: AbortSignal) => {
    const qs = new URLSearchParams();
    if (params?.since) qs.set('since', params.since);
    if (params?.until) qs.set('until', params.until);
    const suffix = qs.toString();
    return reqJSON<DomainsReport>(`/api/v1/domains${suffix ? `?${suffix}` : ''}`, { signal });
  },
  getCloudflareExportCSV: async (params?: { manualOnly?: boolean; listName?: string }): Promise<{ blob: Blob; filename: string }> => {
    const qs = new URLSearchParams({ format: 'csv' });
    if (params?.manualOnly) qs.set('manual_only', 'true');
    if (params?.listName) qs.set('list_name', params.listName);
    const res = await fetch(`/api/v1/export/cloudflare?${qs.toString()}`, { credentials: 'same-origin' });
    if (!res.ok) {
      let msg = `HTTP ${res.status}`;
      try {
        const parsed = (await res.json()) as { error?: string };
        if (parsed.error) msg = parsed.error;
      } catch {
        // Ignore non-JSON error body
      }
      throw new APIError(res.status, msg);
    }
    const cd = res.headers.get('Content-Disposition') ?? '';
    const match = /filename="([^"]+)"/.exec(cd);
    const fallbackName = `${params?.listName || 'aegis_blocklist'}.csv`;
    return { blob: await res.blob(), filename: match?.[1] || fallbackName };
  },
  getConfig: () => reqJSON<Record<string, unknown>>('/api/v1/config'),
  validateConfig: (yamlText: string) =>
    reqJSON<ValidateConfigResponse>('/api/v1/config/validate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/yaml' },
      body: yamlText,
    }),
  applyConfig: (yamlText: string) =>
    reqJSON<ApplyConfigResponse>('/api/v1/config', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/yaml' },
      body: yamlText,
    }),
  saveCloudflareConnection: (payload: CloudflareConnectionRequest) =>
    reqJSON<ApplyConfigResponse>('/api/v1/integrations/cloudflare/connection', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  saveAlertWebhook: (payload: AlertWebhookRequest) =>
    reqJSON<ApplyConfigResponse>('/api/v1/integrations/alerts/webhook', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  deleteAlertWebhook: (name: string) =>
    reqJSON<ApplyConfigResponse>(`/api/v1/integrations/alerts/webhook/${encodeURIComponent(name)}`, {
      method: 'DELETE',
    }),
};

export function actionColor(action?: string): string {
  switch (action) {
    case 'allow':
      return 'teal';
    case 'deny':
      return 'red';
    case 'pow':
    case 'pow-sha256':
    case 'pow-argon2id':
    case 'metarefresh':
      return 'yellow';
    default:
      return 'gray';
  }
}

export function eventKindColor(kind: string): string {
  switch (kind) {
    case 'request.allowed':
    case 'challenge.solved':
      return 'teal';
    case 'request.denied':
    case 'token.replayed':
    case 'challenge.failed':
    case 'firewall.drop':
      return 'red';
    case 'challenge.issued':
    case 'token.binding_mismatch':
      return 'yellow';
    case 'verify.probe':
    default:
      return 'gray';
  }
}

export function formatUptime(sec: number): string {
  if (sec < 60) return `${sec}s`;
  const m = Math.floor(sec / 60);
  if (m < 60) return `${m}m ${sec % 60}s`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ${m % 60}m`;
  const d = Math.floor(h / 24);
  return `${d}d ${h % 24}h`;
}

export function formatBytes(bytes?: number): string {
  if (bytes === undefined || bytes === null || Number.isNaN(bytes) || bytes < 0) return '-';
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let val = bytes / 1024;
  let unit = 0;
  while (val >= 1024 && unit < units.length - 1) {
    val /= 1024;
    unit++;
  }
  return `${val >= 10 ? val.toFixed(1) : val.toFixed(2)} ${units[unit]}`;
}
