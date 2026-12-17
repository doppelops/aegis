import { dump as dumpYAML } from 'js-yaml';

export interface RouteConfig {
  name: string;
  hosts?: string[];
  paths?: string[];
  upstream: string;
  profile?: string;
  rewrite_host?: boolean;
  strip_request_headers?: string[];
  enforcement?: 'enforce' | 'shadow';
  waf?: 'off' | 'observe' | 'enforce';
  display_name?: string;
  /** Endpoint type: web (default), or an agent protocol that answers refusals with JSON and tracks methods. */
  protocol?: '' | 'web' | 'mcp' | 'a2a' | 'agent';
}

export interface ForwardAuthConfig {
  auth_path: string;
  challenge_base_url: string;
  allowed_redirect_hosts?: string[];
}

export interface GeoIPSourceConfig {
  preset?: string;
  url?: string;
  refresh_interval?: string;
  allow_insecure_http?: boolean;
}

export interface GeoIPConfig {
  asn?: GeoIPSourceConfig;
  country?: GeoIPSourceConfig;
}

export interface IdentityConfig {
  trusted_proxies?: string[];
  trusted_secret_header?: string;
  trusted_secret_env?: string;
  trusted_secret_file?: string;
  proxy_protocol?: boolean;
  client_ip_headers?: string[];
  country_header?: string;
  asn_header?: string;
  ja4_header?: string;
  geoip_asn_mmdb?: string;
  geoip_country_mmdb?: string;
  geoip?: GeoIPConfig;
  ipv4_prefix_bits: number;
  ipv6_prefix_bits: number;
}

export interface WebBotAuthDirectoryConfig {
  name: string;
  agent?: string;
  path?: string;
  url?: string;
  action?: string;
  refresh_interval?: string;
  allow_insecure_http?: boolean;
}

export interface WebBotAuthConfig {
  enabled: boolean;
  max_clock_skew: string;
  max_signature_age: string;
  /** Verified signed agents skip the datacenter-challenge preset. */
  skip_datacenter_challenge?: boolean;
  directories?: WebBotAuthDirectoryConfig[];
}

/** Personal Agent Protocol 1.0 (Poppy) session checks. */
export interface PoppyConfig {
  enabled: boolean;
  /** Agents' client_id URLs (https) whose sessions are checked. */
  allowed_clients?: string[];
  /** The aud a session must name; default https://<request host>. */
  audience?: string;
  max_age: string;
  invalid_score: number;
  /** A valid session skips challenges (bans still apply). */
  allow_verified?: boolean;
}

export interface FeedConfig {
  name: string;
  preset?: string;
  type?: string;
  kind?: string;
  path?: string;
  url?: string;
  format?: string;
  cidrs?: string[];
  refresh_interval?: string;
  allow_insecure_http?: boolean;
}

export interface RuleConfig {
  id: string;
  paths?: string[];
  methods?: string[];
  tags?: string[];
  asn?: number[];
  cel?: string;
  action?: string;
  weight?: number;
  emit_tag?: string;
  mode?: string;
}

export interface WebhookAlertConfig {
  name: string;
  url?: string;
  url_env?: string;
  url_file?: string;
  format?: 'json' | 'slack' | 'discord';
  triggers?: string[];
  threshold?: number;
  window?: string;
  cooldown?: string;
  allow_insecure_http?: boolean;
}

export interface AlertsConfig {
  enabled: boolean;
  webhooks?: WebhookAlertConfig[];
}

export interface TrapsConfig {
  enabled: boolean;
  presets?: string[];
  paths?: string[];
  action: 'ban' | 'deny';
  ban_ttl: string;
  status_code: number;
  never_ban?: string[];
}

export interface WAFConfig {
  enabled: boolean;
  mode: 'observe' | 'enforce';
  paranoia_level: number;
  exclude_rules?: number[];
  rules_file?: string;
  request_body_limit: number;
}

export interface ProfileConfig {
  enforcement?: string;
  presets?: string[];
  rules?: RuleConfig[];
}

export type EventHistoryBackend = 'memory' | 'file' | 'sqlite' | 'postgres' | 'mysql' | 'clickhouse';

export interface EventHistoryIngestedConfig {
  enabled?: boolean;
  keep?: string;
  max_events?: number;
}

export interface EventHistoryConfig {
  backend: EventHistoryBackend;
  path?: string;
  dsn_env?: string;
  dsn_file?: string;
  table_prefix?: string;
  keep?: string;
  max_events?: number;
  record?: {
    kinds?: string[];
    allowed_sample_percent?: number | null;
  };
  ingested?: EventHistoryIngestedConfig;
}

export function isDatabaseHistoryBackend(backend?: string): boolean {
  return backend === 'sqlite' || backend === 'postgres' || backend === 'mysql' || backend === 'clickhouse';
}

export function isPersistentHistoryBackend(backend?: string): boolean {
  return backend === 'file' || isDatabaseHistoryBackend(backend);
}

export function effectiveAllowedSamplePercent(history?: EventHistoryConfig): number {
  const pct = history?.record?.allowed_sample_percent;
  if (typeof pct === 'number' && !Number.isNaN(pct)) return pct;
  return isDatabaseHistoryBackend(history?.backend) ? 100 : 1;
}

export function historyBackendLabel(backend?: string): string {
  switch (backend) {
    case 'file':
      return 'File';
    case 'sqlite':
      return 'SQLite';
    case 'postgres':
      return 'Postgres';
    case 'mysql':
      return 'MySQL';
    case 'clickhouse':
      return 'ClickHouse';
    default:
      return 'Memory';
  }
}

export type EventOutputScope = 'all' | 'web' | 'ingested';

export interface EventOutputConfig {
  type: 'stdout' | 'file';
  path?: string;
  scope?: EventOutputScope;
  max_size_mb?: number;
  max_files?: number;
  max_age_days?: number;
  compression?: 'none' | 'gzip' | 'zstd';
}

export interface EventsConfig {
  history?: EventHistoryConfig;
  record_requests?: boolean;
  outputs?: EventOutputConfig[];
}

export interface CloudflareZoneConfig {
  name: string;
  zone_id: string;
  hosts?: string[];
}

export interface CloudflareConfig {
  enabled: boolean;
  api_base_url?: string;
  allow_insecure_http?: boolean;
  api_token_env?: string;
  api_token_file?: string;
  account_id?: string;
  zones?: CloudflareZoneConfig[];
}

export interface BucketConfig {
  name: string;
  scope: string;
  event?: string;
  match_mcp_methods?: string[];
  match_mcp_tools?: string[];
  match_status?: number[];
  window: string;
  limit: number;
  score_delta: number;
  bypass_pass?: boolean;
  ban_ttl?: string;
}

export interface PoWConfig {
  argon2_memory_kib?: number;
  argon2_time?: number;
  argon2_parallelism?: number;
  argon2_bits?: number;
  argon2_max_concurrent?: number;
  verify_rate_limit?: number;
  wasm_fallback?: 'sha256' | 'sha256_harder' | 'reject';
}

export interface AutomationCheckConfig {
  mode: 'off' | 'observe' | 'step_up' | 'enforce';
  threshold: number;
}

/** challenge.interaction: faked-input signals from the challenge page; never refuses on its own. */
export interface InteractionCheckConfig {
  mode: 'off' | 'observe' | 'step_up';
  threshold: number;
}

/** challenge.step_up: the press-and-hold step a check in step_up mode sends a visitor to. */
export interface StepUpConfig {
  /** The first step for a visitor a check sends on: press and hold (default), or straight to the code. */
  first?: 'hold' | 'code';
  hold_ms: number;
  hold_bits: number;
  /** The code step after a failed or faked hold: digits, off, or a plugin's step. */
  code: string;
  code_attempts: number;
}

export interface ReputationConfig {
  enabled: boolean;
  share: boolean;
  share_eu_ips?: boolean;
  hub_url?: string;
  allow_insecure_http?: boolean;
  hub_interval?: string;
  install_id_file?: string;
  window?: string;
  max_ips?: number;
  max_asns?: number;
  never_report?: string[];
}

export interface AegisConfig {
  version: number;
  server: {
    listen: string;
    admin_listen: string;
    mode: string;
    enforcement: string;
    drain_delay?: string;
    shutdown_timeout?: string;
    log_format?: string;
    access_log?: boolean;
    watch_reload?: boolean;
    watch_interval?: string;
    admin?: Record<string, unknown>;
    tls?: Record<string, unknown>;
    proxy: {
      dial_timeout?: string;
      response_header_timeout?: string;
      routes: RouteConfig[];
    };
    forward_auth: ForwardAuthConfig;
  };
  identity: IdentityConfig;
  scoring: {
    thresholds: {
      metarefresh: number;
      pow: number;
      deny: number;
    };
    pow_difficulty: {
      min: number;
      max: number;
    };
    load_backpressure: {
      enabled: boolean;
      p95_latency_ms_trigger: number;
      max_score_offset: number;
      window: string;
      min_samples: number;
    };
  };
  challenge: {
    delivery: string;
    path_prefix: string;
    default_kind: string;
    pow?: PoWConfig;
    automation?: AutomationCheckConfig;
    interaction?: InteractionCheckConfig;
    step_up?: StepUpConfig;
    non_browser_action: string;
    challenge_ttl: string;
    templates_dir?: string;
    token: {
      cookie_name: string;
      ttl: string;
      bind_fields: string[];
      require_strong_binding: boolean;
      signing_keys_file: string;
    };
  };
  store?: Record<string, unknown>;
  events?: EventsConfig;
  alerts?: AlertsConfig;
  traps?: TrapsConfig;
  waf?: WAFConfig;
  reputation?: ReputationConfig;
  feeds: FeedConfig[];
  web_bot_auth: WebBotAuthConfig;
  poppy?: PoppyConfig;
  cloudflare: CloudflareConfig;
  policies: {
    anubis_imports?: string[];
    profiles: Record<string, ProfileConfig>;
  };
  behavior: {
    enabled: boolean;
    max_entries: number;
    replay_threshold: number;
    replay_window: string;
    buckets: BucketConfig[];
  };
}

// Strip null values and empty optional arrays/fields that fail Aegis's strict YAML decoder.
function cleanForYAML(val: unknown): unknown {
  if (val === null || val === undefined) return undefined;
  if (Array.isArray(val)) {
    return val.map(cleanForYAML).filter((v) => v !== undefined);
  }
  if (typeof val === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
      if (v === null || v === undefined) continue;
      // Preset feeds must not carry empty type/url/path/cidrs/0s fields that conflict with preset expansion.
      if (k === 'cidrs' || k === 'paths' || k === 'methods' || k === 'tags' || k === 'asn' || k === 'match_status' || k === 'match_mcp_methods' || k === 'match_mcp_tools' || k === 'presets' || k === 'never_ban' || k === 'exclude_rules') {
        if (Array.isArray(v) && v.length === 0) continue;
      }
      if ((k === 'refresh_interval' || k === 'ban_ttl' || k === 'window' || k === 'cooldown') && (v === '' || v === '0s')) continue;
      if ((k === 'url' || k === 'url_env' || k === 'url_file' || k === 'rules_file' || k === 'waf' || k === 'protocol') && v === '') continue;
      const cleaned = cleanForYAML(v);
      if (cleaned !== undefined) {
        out[k] = cleaned;
      }
    }
    return out;
  }
  return val;
}

export function configToYAML(cfg: AegisConfig): string {
  const cleaned = cleanForYAML(structuredClone(cfg)) as Record<string, unknown>;
  // Clean preset feeds explicitly so zeroed non-preset fields never cause validation errors.
  if (Array.isArray(cleaned.feeds)) {
    cleaned.feeds = cleaned.feeds.map((f) => {
      const feed = f as Record<string, unknown>;
      if (feed.preset) {
        const minimal: Record<string, unknown> = { name: feed.name || feed.preset, preset: feed.preset };
        if (feed.kind) minimal.kind = feed.kind;
        if (feed.refresh_interval && feed.refresh_interval !== '0s') minimal.refresh_interval = feed.refresh_interval;
        return minimal;
      }
      return feed;
    });
  }
  // Clean events.history.ingested optional zero/empty overrides so omitted limits stay unset.
  const eventsObj = cleaned.events as Record<string, unknown> | undefined;
  const histObj = eventsObj?.history as Record<string, unknown> | undefined;
  const ingObj = histObj?.ingested as Record<string, unknown> | undefined;
  if (ingObj) {
    if (ingObj.keep === '' || ingObj.keep === '0s') delete ingObj.keep;
    if (typeof ingObj.max_events === 'number' && ingObj.max_events <= 0) delete ingObj.max_events;
    if (Object.keys(ingObj).length === 0) delete histObj?.ingested;
  }
  if (Array.isArray(eventsObj?.outputs)) {
    for (const out of eventsObj.outputs) {
      if (out && typeof out === 'object') {
        const o = out as Record<string, unknown>;
        if (o.scope === '' || o.scope === 'all') delete o.scope;
      }
    }
  }
  const idObj = cleaned.identity as Record<string, unknown> | undefined;
  const geoObj = idObj?.geoip as Record<string, unknown> | undefined;
  if (geoObj) {
    for (const slot of ['asn', 'country'] as const) {
      const s = geoObj[slot] as Record<string, unknown> | undefined;
      if (!s) continue;
      if (s.preset === '') delete s.preset;
      if (s.url === '') delete s.url;
      if (!s.allow_insecure_http) delete s.allow_insecure_http;
      if (!s.preset && !s.url) {
        delete s.refresh_interval;
      }
      if (Object.keys(s).length === 0) delete geoObj[slot];
    }
    if (Object.keys(geoObj).length === 0) delete idObj?.geoip;
  }
  return dumpYAML(cleaned, { lineWidth: 120, noRefs: true });
}
