import { dump as dumpYAML } from 'js-yaml';

export interface RouteConfig {
  name: string;
  hosts?: string[];
  paths?: string[];
  upstream: string;
  profile?: string;
  rewrite_host?: boolean;
  strip_request_headers?: string[];
}

export interface ForwardAuthConfig {
  auth_path: string;
  challenge_base_url: string;
  allowed_redirect_hosts?: string[];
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
  directories?: WebBotAuthDirectoryConfig[];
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
  mode?: string;
}

export interface ProfileConfig {
  enforcement?: string;
  presets?: string[];
  rules?: RuleConfig[];
}

export interface BucketConfig {
  name: string;
  scope: string;
  event?: string;
  match_status?: number[];
  window: string;
  limit: number;
  score_delta: number;
  bypass_pass?: boolean;
  ban_ttl?: string;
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
  feeds: FeedConfig[];
  web_bot_auth: WebBotAuthConfig;
  crowdsec: {
    enabled: boolean;
    lapi_url: string;
    api_key_env?: string;
    api_key_file?: string;
    poll_interval: string;
    allow_insecure_http: boolean;
    push_alerts: boolean;
    machine_id: string;
    password_env?: string;
    password_file?: string;
    alert_threshold: number;
    alert_window: string;
    alert_decision_ttl: string;
  };
  cloudflare: {
    enabled: boolean;
    dry_run: boolean;
    writer_enabled: boolean;
    api_base_url: string;
    allow_insecure_http: boolean;
    api_token_env?: string;
    api_token_file?: string;
    account_id: string;
    list_id: string;
    max_items: number;
    item_ttl: string;
    reconcile_interval: string;
    asn_rule: {
      enabled: boolean;
      zone_id: string;
      ruleset_id: string;
      rule_id: string;
      action: string;
      max_asns: number;
    };
    under_attack: {
      enabled: boolean;
      zone_id: string;
      enable_threshold: number;
      disable_threshold: number;
      window: string;
      min_hold: string;
      baseline_security_level: string;
    };
  };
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
      if (k === 'cidrs' || k === 'paths' || k === 'methods' || k === 'tags' || k === 'asn' || k === 'match_status') {
        if (Array.isArray(v) && v.length === 0) continue;
      }
      if ((k === 'refresh_interval' || k === 'ban_ttl') && (v === '' || v === '0s')) continue;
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
  return dumpYAML(cleaned, { lineWidth: 120, noRefs: true });
}
